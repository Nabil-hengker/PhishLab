"""IDNA2008 + UTS #46 processing for PhishLab research.

This module deliberately separates IDN parsing/validation from DNS/network access.
It uses the third-party ``idna`` package, which implements IDNA2008 and exposes
UTS #46 compatibility mapping. Non-transitional processing is used because the
industry has transitioned to IDNA2008 behavior for deviation characters.
"""
from __future__ import annotations

from dataclasses import dataclass, asdict
from functools import lru_cache
import hashlib
import json

import idna

IDNA_PROCESSING = "IDNA2008+UTS46-nontransitional"
UTS46_TRANSITIONAL = False
UTS46_STD3_RULES = True


@dataclass(frozen=True)
class LabelResult:
    input_label: str
    mapped_label: str | None
    alabel: str | None
    ulabel: str | None
    valid: bool
    punycode: bool
    error_type: str | None = None
    error: str | None = None


def _clean_hostname(hostname: str) -> str:
    if not isinstance(hostname, str):
        raise TypeError("hostname harus berupa string")
    return hostname.strip().rstrip(".")


def process_label(label: str) -> dict:
    """Map + validate one DNS label using UTS #46 then IDNA2008.

    No DNS request is performed. The return value is suitable for experiment
    logs because both A-label and U-label forms are preserved.
    """
    original = label or ""
    if not original:
        result = LabelResult(original, None, None, None, False, False, "EMPTY_LABEL", "Label kosong")
        return asdict(result)

    try:
        # UTS #46 compatibility mapping is a UI/input preprocessing step.
        # idna.encode then performs IDNA2008 validity/context/Bidi checks.
        mapped = idna.uts46_remap(
            original,
            std3_rules=UTS46_STD3_RULES,
            transitional=UTS46_TRANSITIONAL,
        )
        alabel = idna.encode(
            mapped,
            uts46=False,
            std3_rules=UTS46_STD3_RULES,
            transitional=False,
        ).decode("ascii")
        ulabel = idna.decode(alabel, uts46=False, std3_rules=UTS46_STD3_RULES)
        result = LabelResult(
            input_label=original,
            mapped_label=mapped,
            alabel=alabel.lower(),
            ulabel=ulabel.lower(),
            valid=True,
            punycode=alabel.lower().startswith("xn--"),
        )
    except idna.IDNAError as error:
        result = LabelResult(
            input_label=original,
            mapped_label=None,
            alabel=None,
            ulabel=None,
            valid=False,
            punycode=original.lower().startswith("xn--"),
            error_type=type(error).__name__,
            error=str(error),
        )
    return asdict(result)


def process_hostname(hostname: str) -> dict:
    """Process a hostname label-by-label without any network resolution."""
    clean = _clean_hostname(hostname)
    if not clean:
        return {
            "valid": False,
            "input_hostname": clean,
            "ascii_hostname": None,
            "unicode_hostname": None,
            "punycode": False,
            "processing": IDNA_PROCESSING,
            "labels": [],
            "errors": [{"error_type": "EMPTY_HOSTNAME", "error": "Hostname kosong"}],
        }

    raw_labels = clean.split(".")
    results = [process_label(label) for label in raw_labels]
    errors = [
        {"index": index, "label": result["input_label"], "error_type": result["error_type"], "error": result["error"]}
        for index, result in enumerate(results)
        if not result["valid"]
    ]
    valid = not errors
    ascii_hostname = ".".join(result["alabel"] for result in results) if valid else None
    unicode_hostname = ".".join(result["ulabel"] for result in results) if valid else None
    return {
        "valid": valid,
        "input_hostname": clean,
        "ascii_hostname": ascii_hostname,
        "unicode_hostname": unicode_hostname,
        "punycode": any(result["punycode"] for result in results),
        "processing": IDNA_PROCESSING,
        "uts46_transitional": UTS46_TRANSITIONAL,
        "std3_rules": UTS46_STD3_RULES,
        "labels": results,
        "errors": errors,
    }


def to_ascii(hostname: str) -> str:
    result = process_hostname(hostname)
    if not result["valid"]:
        first = result["errors"][0] if result["errors"] else {"error": "IDNA invalid"}
        raise ValueError(first.get("error") or "IDNA invalid")
    return result["ascii_hostname"]


def to_unicode(hostname: str) -> str:
    result = process_hostname(hostname)
    if not result["valid"]:
        return _clean_hostname(hostname).casefold()
    return result["unicode_hostname"]


def metadata() -> dict:
    unicode_version = getattr(idna.idnadata, "__version__", "unknown")
    payload = {
        "library": "idna",
        "library_version": getattr(idna, "__version__", "unknown"),
        "idna_data_unicode_version": unicode_version,
        "processing": IDNA_PROCESSING,
        "uts46_transitional": UTS46_TRANSITIONAL,
        "std3_rules": UTS46_STD3_RULES,
    }
    payload["fingerprint"] = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:16]
    return payload
