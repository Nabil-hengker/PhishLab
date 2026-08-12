#!/usr/bin/env python3
"""Generate a controlled, network-safe homograph dataset for PhishLab.

Safety design
-------------
* Generates only names under the reserved ``.test`` TLD.
* Never performs DNS, HTTP, WHOIS, VirusTotal, or registration operations.
* Produces deterministic synthetic strings for controlled experiments.

The generated rows are labelled as synthetic attack/control examples. A
``phishing`` ground-truth label here means "constructed attack example"; it
must not be interpreted as evidence that a live website exists.
"""
from __future__ import annotations

import argparse
import csv
from collections import defaultdict
from pathlib import Path
import re
import sys
import unicodedata

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import homograph_engine  # noqa: E402
import idna_engine  # noqa: E402

GENERATOR_VERSION = "1.0.0-controlled-test-tld"
RESERVED_TLD = "test"


def reference_label(official_domain: str) -> str:
    # Protected-brand entries in PhishLab are apex domains. The first label
    # therefore gives the brand/reference token for both .com and .co.id forms.
    return (official_domain or "").strip().lower().split(".")[0]


def reverse_confusables() -> dict[str, list[str]]:
    """Index one-codepoint non-ASCII sources by one-codepoint ASCII prototype."""
    index: dict[str, list[str]] = defaultdict(list)
    for source, target in homograph_engine.confusable_map().items():
        if len(source) != 1 or len(target) != 1:
            continue
        if ord(source) <= 127 or ord(target) > 127:
            continue
        prototype = target.casefold()
        # Research generator focuses on visible letter-to-letter confusables.
        # This avoids format/invisible characters and numeral substitutions
        # that belong in separate typosquatting/control experiments.
        if not re.fullmatch(r"[a-z]", prototype):
            continue
        if not unicodedata.category(source).startswith("L"):
            continue
        if homograph_engine.is_default_ignorable(source):
            continue
        if homograph_engine.unicode_script(source) in {"Common", "Inherited", "Unknown"}:
            continue
        index[prototype].append(source)
    for key in index:
        index[key] = sorted(
            set(index[key]),
            key=lambda ch: (homograph_engine.unicode_script(ch), ord(ch)),
        )
    return index


REVERSE = reverse_confusables()


def valid_variant(candidate: str, reference: str) -> bool:
    result = idna_engine.process_label(candidate)
    if not result["valid"]:
        return False
    return (
        candidate.casefold() != reference.casefold()
        and homograph_engine.uts39_internal_skeleton(candidate)
        == homograph_engine.uts39_internal_skeleton(reference)
    )




def canonical_key(candidate: str) -> str:
    result = idna_engine.process_label(candidate)
    return (result.get("alabel") or candidate).casefold()

def replacement_options(reference: str) -> list[tuple[int, str, str]]:
    options = []
    for pos, char in enumerate(reference.casefold()):
        for replacement in REVERSE.get(char, []):
            candidate = reference[:pos] + replacement + reference[pos + 1 :]
            if valid_variant(candidate, reference):
                options.append((pos, replacement, homograph_engine.unicode_script(replacement)))
    return options


def apply_replacements(reference: str, replacements: list[tuple[int, str, str]]) -> str:
    chars = list(reference)
    for pos, replacement, _script in replacements:
        chars[pos] = replacement
    return "".join(chars)


def choose_single(reference: str, options, exclude=frozenset()):
    for option in options:
        candidate = apply_replacements(reference, [option])
        if canonical_key(candidate) in exclude:
            continue
        if valid_variant(candidate, reference):
            return candidate
    return None


def choose_multi(reference: str, options, minimum=2, exclude=frozenset()):
    by_pos = {}
    for option in options:
        by_pos.setdefault(option[0], option)
    selected = list(by_pos.values())[: max(minimum, 2)]
    if len(selected) < minimum:
        return None
    candidate = apply_replacements(reference, selected)
    if canonical_key(candidate) in exclude or not valid_variant(candidate, reference):
        return None
    return candidate


def choose_mixed(reference: str, options, exclude=frozenset()):
    # Prefer a different one-character mutation than H1; otherwise try pairs.
    for option in options[1:] + options[:1]:
        candidate = apply_replacements(reference, [option])
        if canonical_key(candidate) in exclude or not valid_variant(candidate, reference):
            continue
        if homograph_engine.unicode_profile(candidate)["mixed_script"]:
            return candidate
    for i, first in enumerate(options):
        for second in options[i + 1 :]:
            if first[0] == second[0]:
                continue
            candidate = apply_replacements(reference, [first, second])
            if canonical_key(candidate) in exclude or not valid_variant(candidate, reference):
                continue
            if homograph_engine.unicode_profile(candidate)["mixed_script"]:
                return candidate
    return None


def choose_whole_script(reference: str, options, exclude=frozenset()):
    by_script: dict[str, dict[int, tuple[int, str, str]]] = defaultdict(dict)
    for option in options:
        pos, _replacement, script = option
        if script in {"Latin", "Common", "Inherited", "Unknown"}:
            continue
        by_script[script].setdefault(pos, option)

    significant_positions = [i for i, ch in enumerate(reference) if ch.isalpha()]
    for script in sorted(by_script):
        choices = by_script[script]
        if not significant_positions or any(pos not in choices for pos in significant_positions):
            continue
        candidate = apply_replacements(reference, [choices[pos] for pos in significant_positions])
        if canonical_key(candidate) in exclude or not valid_variant(candidate, reference):
            continue
        profile = homograph_engine.unicode_profile(candidate)
        resolved = set(profile["resolved_script_set"])
        if profile["single_script"] and script in resolved:
            return candidate
    return None


def choose_punycode_variant(reference: str, options, exclude_unicode=frozenset()):
    # Find a valid Unicode confusable not already used, then expose its A-label.
    candidates = []
    for option in options:
        candidates.append(apply_replacements(reference, [option]))
    for i, first in enumerate(options):
        for second in options[i + 1 :]:
            if first[0] != second[0]:
                candidates.append(apply_replacements(reference, [first, second]))
    for candidate in candidates:
        if canonical_key(candidate) in exclude_unicode or not valid_variant(candidate, reference):
            continue
        encoded = idna_engine.process_label(candidate)
        if encoded["valid"] and encoded["punycode"]:
            return candidate, encoded["alabel"]
    return None, None


def build_row(row_id: str, brand: dict, label: str, attack_type: str, split: str,
              ground_truth: str = "phishing", representation: str = "unicode") -> dict:
    processed = idna_engine.process_label(label)
    unicode_label = processed["ulabel"] if processed["valid"] else label
    alabel = processed["alabel"] if processed["valid"] else None
    emitted_label = alabel if representation == "punycode" and alabel else unicode_label
    profile = homograph_engine.unicode_profile(unicode_label)
    return {
        "id": row_id,
        "url": f"https://{emitted_label}.{RESERVED_TLD}",
        "ground_truth": ground_truth,
        "brand": brand["brand"],
        "official_domain": brand["official_domain"],
        "category": "controlled_homograph" if ground_truth == "phishing" else "controlled_benign",
        "attack_type": attack_type,
        "unicode_scripts": "|".join(profile["scripts"]),
        "resolved_script_set": "|".join(profile["resolved_script_set"]),
        "punycode": str(bool(alabel and alabel.startswith("xn--"))).lower(),
        "representation": representation,
        "variant_unicode": unicode_label,
        "variant_alabel": alabel or "",
        "source": f"phishlab-generator-{GENERATOR_VERSION}",
        "dataset_split": split,
        "family_id": re.sub(r"[^a-z0-9]+", "-", brand["brand"].casefold()).strip("-") + "-controlled-v1",
        "synthetic": "true",
        "reserved_tld": RESERVED_TLD,
        "network_safe": "true",
        "notes": "SYNTHETIC_NON_RESOLVING_RESEARCH_EXAMPLE",
    }


def generate_for_brand(brand: dict, split: str, counter_start: int):
    ref = reference_label(brand["official_domain"])
    if not ref or not re.fullmatch(r"[a-z0-9-]+", ref):
        return [], counter_start, [f"SKIP {brand['brand']}: reference label bukan ASCII sederhana ({ref!r})"]

    options = replacement_options(ref)
    used = set()
    variants = []
    warnings = []

    single = choose_single(ref, options, used)
    if single:
        used.add(canonical_key(single))
        variants.append((single, "H1_SINGLE_CHARACTER_CONFUSABLE", "unicode"))
    else:
        warnings.append(f"{brand['brand']}: H1 tidak dapat dibentuk")

    multi = choose_multi(ref, options, 2, used)
    if multi:
        used.add(canonical_key(multi))
        variants.append((multi, "H2_MULTI_CHARACTER_CONFUSABLE", "unicode"))
    else:
        warnings.append(f"{brand['brand']}: H2 tidak dapat dibentuk")

    mixed = choose_mixed(ref, options, used)
    if mixed:
        used.add(canonical_key(mixed))
        variants.append((mixed, "H3_MIXED_SCRIPT_HOMOGRAPH", "unicode"))
    else:
        warnings.append(f"{brand['brand']}: H3 tidak dapat dibentuk")

    whole = choose_whole_script(ref, options, used)
    if whole:
        used.add(canonical_key(whole))
        variants.append((whole, "H4_WHOLE_SCRIPT_CONFUSABLE", "unicode"))
    else:
        warnings.append(f"{brand['brand']}: H4 tidak dapat dibentuk")

    puny_unicode, puny_alabel = choose_punycode_variant(ref, options, used)
    if puny_unicode and puny_alabel:
        used.add(canonical_key(puny_unicode))
        variants.append((puny_unicode, "H5_PUNYCODE_HOMOGRAPH", "punycode"))
    else:
        warnings.append(f"{brand['brand']}: H5 tidak dapat dibentuk")

    rows = []
    counter = counter_start
    for label, attack_type, representation in variants:
        rows.append(build_row(f"SYN-{counter:05d}", brand, label, attack_type, split, representation=representation))
        counter += 1

    # A benign homograph-control row: exact ASCII reference label under .test.
    # It is benign for the *homograph* task (no Unicode confusable mutation), not
    # a claim about ownership of a live domain.
    rows.append(build_row(
        f"SYN-{counter:05d}", brand, ref, "BENIGN_ASCII_REFERENCE", split,
        ground_truth="benign", representation="unicode"
    ))
    counter += 1
    return rows, counter, warnings


def load_brands(path: Path):
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        rows = []
        for row in csv.DictReader(handle):
            domain = (row.get("official_domain") or "").strip().lower()
            if not domain:
                continue
            rows.append({
                "brand": (row.get("brand") or domain).strip(),
                "official_domain": domain,
                "category": (row.get("category") or "unknown").strip(),
            })
        return rows


def main():
    parser = argparse.ArgumentParser(description="Generate controlled .test homograph dataset (zero network).")
    parser.add_argument("--brands", default=str(ROOT / "data" / "protected_brands.csv"))
    parser.add_argument("--output", default=str(ROOT / "data" / "generated_homograph_development.csv"))
    parser.add_argument("--split", choices=["development", "test"], default="development")
    parser.add_argument("--limit-brands", type=int, default=0, help="0 = semua brand")
    args = parser.parse_args()

    brands = load_brands(Path(args.brands))
    if args.limit_brands > 0:
        brands = brands[: args.limit_brands]

    rows = []
    warnings = []
    counter = 1
    for brand in brands:
        generated, counter, brand_warnings = generate_for_brand(brand, args.split, counter)
        rows.extend(generated)
        warnings.extend(brand_warnings)

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "id", "url", "ground_truth", "brand", "official_domain", "category", "attack_type",
        "unicode_scripts", "resolved_script_set", "punycode", "representation", "variant_unicode",
        "variant_alabel", "source", "dataset_split", "family_id", "synthetic", "reserved_tld",
        "network_safe", "notes",
    ]
    with output.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    print(f"Generated {len(rows)} rows from {len(brands)} brands -> {output}")
    print("Network access performed: NO")
    print(f"Reserved suffix: .{RESERVED_TLD}")
    if warnings:
        print(f"Warnings: {len(warnings)}")
        for item in warnings[:20]:
            print(" -", item)
        if len(warnings) > 20:
            print(f" - ... {len(warnings) - 20} warning lain")


if __name__ == "__main__":
    main()
