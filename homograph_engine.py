"""Unicode-aware homograph analysis for PhishLab.

Research scope
--------------
This module implements the UTS #39 *internalSkeleton* transformation for
case-folded domain labels using a frozen copy of Unicode 17.0.0 security data.
It intentionally does not claim full bidiSkeleton conformance; domain labels
containing RTL scripts are still script-analyzed and marked for review.

Data files are vendored under data/unicode so experiments remain reproducible.
"""
from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
import hashlib
import json
import unicodedata
import regex

UNICODE_SECURITY_VERSION = "17.0.0"
DATA_DIR = Path(__file__).resolve().parent / "data" / "unicode"
CONFUSABLES_PATH = DATA_DIR / f"confusables-{UNICODE_SECURITY_VERSION}.txt"
SCRIPTS_PATH = DATA_DIR / f"Scripts-{UNICODE_SECURITY_VERSION}.txt"
DERIVED_CORE_PATH = DATA_DIR / f"DerivedCoreProperties-{UNICODE_SECURITY_VERSION}.txt"

IGNORED_SCRIPTS = {"Common", "Inherited", "Unknown"}
RTL_SCRIPTS = {
    "Arabic", "Hebrew", "Syriac", "Thaana", "Nko", "Adlam", "Mandaic",
    "Manichaean", "Psalter_Pahlavi", "Phoenician", "Samaritan",
}


def _parse_codepoints(field: str) -> str:
    return "".join(chr(int(part, 16)) for part in field.strip().split())


def _parse_range(field: str) -> tuple[int, int]:
    field = field.strip()
    if ".." in field:
        left, right = field.split("..", 1)
        return int(left, 16), int(right, 16)
    cp = int(field, 16)
    return cp, cp


@lru_cache(maxsize=1)
def confusable_map() -> dict[str, str]:
    mapping: dict[str, str] = {}
    with CONFUSABLES_PATH.open("r", encoding="utf-8") as handle:
        for raw in handle:
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            fields = [part.strip() for part in line.split(";")]
            if len(fields) < 2:
                continue
            source = _parse_codepoints(fields[0])
            target = _parse_codepoints(fields[1])
            # Current UTS #39 data maps source characters to prototypes.
            # Keep generic sequence support for forward compatibility.
            mapping[source] = target
    return mapping


@lru_cache(maxsize=1)
def _confusable_keys_by_length() -> tuple[tuple[int, ...], dict[int, dict[str, str]]]:
    buckets: dict[int, dict[str, str]] = {}
    for source, target in confusable_map().items():
        buckets.setdefault(len(source), {})[source] = target
    lengths = tuple(sorted(buckets, reverse=True))
    return lengths, buckets


@lru_cache(maxsize=1)
def script_ranges() -> tuple[tuple[int, ...], tuple[tuple[int, int, str], ...]]:
    ranges = []
    with SCRIPTS_PATH.open("r", encoding="utf-8") as handle:
        for raw in handle:
            line = raw.split("#", 1)[0].strip()
            if not line or ";" not in line:
                continue
            field, script = [part.strip() for part in line.split(";", 1)]
            start, end = _parse_range(field)
            ranges.append((start, end, script))
    ranges.sort(key=lambda item: item[0])
    starts = tuple(item[0] for item in ranges)
    return starts, tuple(ranges)


@lru_cache(maxsize=1)
def default_ignorable_ranges() -> tuple[tuple[int, ...], tuple[tuple[int, int], ...]]:
    ranges = []
    with DERIVED_CORE_PATH.open("r", encoding="utf-8") as handle:
        for raw in handle:
            line = raw.split("#", 1)[0].strip()
            if not line or ";" not in line:
                continue
            field, prop = [part.strip() for part in line.split(";", 1)]
            if prop != "Default_Ignorable_Code_Point":
                continue
            ranges.append(_parse_range(field))
    ranges.sort(key=lambda item: item[0])
    starts = tuple(item[0] for item in ranges)
    return starts, tuple(ranges)


def _in_ranges(cp: int, starts: tuple[int, ...], ranges: tuple[tuple[int, int], ...]) -> bool:
    index = bisect_right(starts, cp) - 1
    return index >= 0 and ranges[index][0] <= cp <= ranges[index][1]


def is_default_ignorable(char: str) -> bool:
    starts, ranges = default_ignorable_ranges()
    return _in_ranges(ord(char), starts, ranges)


def unicode_script(char: str) -> str:
    starts, ranges = script_ranges()
    cp = ord(char)
    index = bisect_right(starts, cp) - 1
    if index >= 0:
        start, end, script = ranges[index]
        if start <= cp <= end:
            return script
    return "Unknown"


def scripts_in(value: str, include_common: bool = False) -> list[str]:
    """Legacy Script-property view, retained for human-readable evidence."""
    scripts = []
    seen = set()
    for char in value:
        script = unicode_script(char)
        if not include_common and script in IGNORED_SCRIPTS:
            continue
        if script not in seen:
            seen.add(script)
            scripts.append(script)
    return scripts


@lru_cache(maxsize=1)
def _script_extension_patterns() -> dict[str, regex.Pattern]:
    """Compile Unicode 17 Script_Extensions patterns from the pinned regex build.

    The ``regex`` package version pinned by PhishLab declares Unicode 17.0.0
    support and exposes the Unicode Script_Extensions (scx) property. This
    avoids mixing a Unicode-17 UTS #39 dataset with an older ScriptExtensions
    table from the host operating system.
    """
    _starts, ranges = script_ranges()
    names = sorted({item[2] for item in ranges if item[2] != "Unknown"})
    patterns = {}
    for script in names:
        try:
            patterns[script] = regex.compile(rf"\A\p{{Script_Extensions={script}}}\Z")
        except regex.error:
            # A defensive fallback for an alias not understood by the regex
            # build. unicode_script() remains available below.
            continue
    return patterns


@lru_cache(maxsize=8192)
def script_extensions(char: str) -> frozenset[str]:
    """Return the Unicode Script_Extensions set for one character."""
    if not char or len(char) != 1:
        return frozenset()
    matches = {
        script
        for script, pattern in _script_extension_patterns().items()
        if pattern.fullmatch(char) is not None
    }
    if matches:
        return frozenset(matches)
    return frozenset({unicode_script(char)})


def augmented_script_set(char: str) -> frozenset[str] | None:
    """UTS #39 augmented script set.

    ``None`` represents ALL. Common/Inherited are therefore neutral during
    resolved-script intersection. CJK writing-system pseudo scripts are added
    exactly as described by UTS #39 section 5.1.
    """
    scripts = set(script_extensions(char))
    if "Common" in scripts or "Inherited" in scripts:
        return None
    scripts.discard("Unknown")
    if not scripts:
        return None
    if "Han" in scripts:
        scripts.update({"Hanb", "Jpan", "Kore"})
    if "Hiragana" in scripts:
        scripts.add("Jpan")
    if "Katakana" in scripts:
        scripts.add("Jpan")
    if "Hangul" in scripts:
        scripts.add("Kore")
    if "Bopomofo" in scripts:
        scripts.add("Hanb")
    return frozenset(scripts)


def resolved_script_set(value: str) -> frozenset[str]:
    """Return the UTS #39 resolved script set for a string.

    ALL is represented by the literal value ``{"ALL"}`` when every character
    is neutral (Common/Inherited). An empty set means mixed-script.
    """
    resolved: set[str] | None = None
    for char in value or "":
        augmented = augmented_script_set(char)
        if augmented is None:
            continue
        if resolved is None:
            resolved = set(augmented)
        else:
            resolved.intersection_update(augmented)
        if not resolved:
            return frozenset()
    return frozenset({"ALL"}) if resolved is None else frozenset(resolved)


def script_extension_evidence(value: str) -> list[dict]:
    details = []
    for index, char in enumerate(value or ""):
        scx = sorted(script_extensions(char))
        augmented = augmented_script_set(char)
        details.append({
            "position": index,
            "character": char,
            "codepoint": codepoint_label(char),
            "script": unicode_script(char),
            "script_extensions": scx,
            "augmented_script_set": ["ALL"] if augmented is None else sorted(augmented),
        })
    return details

def has_rtl_script(value: str) -> bool:
    return bool(set(scripts_in(value)) & RTL_SCRIPTS)


def uts39_internal_skeleton(value: str) -> str:
    """Case-folded UTS #39 internalSkeleton for research-grade label comparison.

    UTS #39 internalSkeleton: NFD -> remove Default_Ignorable_Code_Point ->
    map each source to its prototype -> NFD. Case-folding is applied first as
    recommended for identifier security comparisons.
    """
    text = unicodedata.normalize("NFD", (value or "").casefold())
    text = "".join(ch for ch in text if not is_default_ignorable(ch))
    lengths, buckets = _confusable_keys_by_length()
    out = []
    i = 0
    while i < len(text):
        matched = False
        for length in lengths:
            token = text[i:i + length]
            target = buckets[length].get(token)
            if target is None:
                continue
            out.append(target)
            i += length
            matched = True
            break
        if not matched:
            out.append(text[i])
            i += 1
    return unicodedata.normalize("NFD", "".join(out))


def codepoint_label(char: str) -> str:
    return f"U+{ord(char):04X}"


def character_evidence(value: str) -> list[dict]:
    """Explain character-level confusable mappings for a Unicode label."""
    mapping = confusable_map()
    evidence = []
    for index, char in enumerate(value):
        mapped = mapping.get(char)
        if mapped is None or mapped == char:
            continue
        evidence.append({
            "position": index,
            "character": char,
            "codepoint": codepoint_label(char),
            "name": unicodedata.name(char, "UNKNOWN"),
            "script": unicode_script(char),
            "prototype": mapped,
            "prototype_codepoints": [codepoint_label(item) for item in mapped],
            "prototype_names": [unicodedata.name(item, "UNKNOWN") for item in mapped],
        })
    return evidence


def unicode_profile(value: str) -> dict:
    significant_scripts = scripts_in(value)
    all_scripts = scripts_in(value, include_common=True)
    non_ascii = [ch for ch in value if ord(ch) > 127]
    resolved = resolved_script_set(value)
    mixed = len(resolved) == 0
    return {
        "scripts": significant_scripts,
        "all_scripts": all_scripts,
        "resolved_script_set": sorted(resolved),
        "mixed_script": mixed,
        "single_script": not mixed,
        "contains_non_ascii": bool(non_ascii),
        "non_ascii_count": len(non_ascii),
        "contains_rtl_script": has_rtl_script(value),
        "script_extensions": script_extension_evidence(value),
    }

def classify_confusable(candidate: str, reference: str, punycode: bool = False) -> dict:
    """Classify a candidate/reference label pair using frozen Unicode data."""
    candidate = (candidate or "").casefold()
    reference = (reference or "").casefold()
    cand_profile = unicode_profile(candidate)
    ref_profile = unicode_profile(reference)
    cand_skeleton = uts39_internal_skeleton(candidate)
    ref_skeleton = uts39_internal_skeleton(reference)
    skeleton_match = bool(candidate and reference and cand_skeleton == ref_skeleton)
    cand_resolved = set(cand_profile["resolved_script_set"])
    ref_resolved = set(ref_profile["resolved_script_set"])
    shared_scripts = bool(
        "ALL" in cand_resolved
        or "ALL" in ref_resolved
        or (cand_resolved & ref_resolved)
    )

    confusable_class = None
    if skeleton_match and candidate != reference:
        if not shared_scripts:
            if cand_profile["single_script"] and ref_profile["single_script"]:
                confusable_class = "WHOLE_SCRIPT_CONFUSABLE"
            else:
                confusable_class = "MIXED_SCRIPT_CONFUSABLE"
        else:
            confusable_class = "SINGLE_SCRIPT_CONFUSABLE"

    if punycode and skeleton_match and candidate != reference:
        attack_type = "PUNYCODE_HOMOGRAPH"
    elif confusable_class:
        attack_type = confusable_class
    elif cand_profile["mixed_script"]:
        attack_type = "MIXED_SCRIPT_REVIEW"
    elif punycode:
        attack_type = "IDN_REVIEW"
    else:
        attack_type = None

    return {
        "skeleton_match": skeleton_match,
        "candidate_skeleton": cand_skeleton,
        "reference_skeleton": ref_skeleton,
        "candidate_profile": cand_profile,
        "reference_profile": ref_profile,
        "confusable_class": confusable_class,
        "attack_type": attack_type,
        "character_evidence": character_evidence(candidate),
    }


def data_fingerprint() -> str:
    digest = hashlib.sha256()
    for path in (CONFUSABLES_PATH, SCRIPTS_PATH, DERIVED_CORE_PATH):
        digest.update(path.name.encode("utf-8"))
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    return digest.hexdigest()[:16]


def metadata() -> dict:
    return {
        "unicode_security_version": UNICODE_SECURITY_VERSION,
        "unicode_data_fingerprint": data_fingerprint(),
        "algorithm": "UTS39-internalSkeleton-casefolded+resolved-script-set",
        "bidi_scope": "internalSkeleton only; full bidiSkeleton not claimed",
        "script_extensions": {
            "implementation": "regex Script_Extensions property",
            "regex_version": getattr(regex, "__version__", "unknown"),
            "unicode_version": "17.0.0",
            "resolved_script_set": "UTS39 section 5.1 augmented-script intersection",
        },
        "files": [CONFUSABLES_PATH.name, SCRIPTS_PATH.name, DERIVED_CORE_PATH.name],
    }
