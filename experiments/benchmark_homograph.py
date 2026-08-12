#!/usr/bin/env python3
"""Offline algorithm benchmark for homograph datasets with a known target brand.

Required columns: url, ground_truth, brand.
`brand` can contain the protected brand name or its official domain.
No network request, VirusTotal, WHOIS, or redirect resolution is performed.
"""
import argparse
import csv
import json
import sys
import urllib.parse
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import app  # noqa: E402
import homograph_engine  # noqa: E402


def resolve_brand(value):
    key = (value or "").strip().casefold()
    for row in app.PROTECTED_BRANDS:
        if key in {row["brand"].casefold(), row["official_domain"].casefold()}:
            return row
    return None


def confusion(rows, pred_key):
    c = Counter()
    for row in rows:
        truth = row["truth"]
        pred = row[pred_key]
        if truth == "phishing" and pred:
            c["TP"] += 1
        elif truth == "benign" and not pred:
            c["TN"] += 1
        elif truth == "benign" and pred:
            c["FP"] += 1
        else:
            c["FN"] += 1
    total = sum(c.values())
    precision = c["TP"] / (c["TP"] + c["FP"]) if c["TP"] + c["FP"] else 0
    recall = c["TP"] / (c["TP"] + c["FN"]) if c["TP"] + c["FN"] else 0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0
    return {
        **{k: c[k] for k in ("TP", "TN", "FP", "FN")},
        "accuracy": (c["TP"] + c["TN"]) / total if total else 0,
        "precision": precision,
        "recall": recall,
        "f1": f1,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("csv_file")
    parser.add_argument("--output", default="homograph_benchmark.json")
    args = parser.parse_args()

    with Path(args.csv_file).open("r", encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))

    evaluated, skipped = [], []
    for row in rows:
        truth = (row.get("ground_truth") or "").strip().lower()
        if truth not in {"benign", "phishing"}:
            skipped.append({"id": row.get("id"), "reason": "invalid truth"})
            continue
        brand = resolve_brand(row.get("brand"))
        if not brand:
            skipped.append({"id": row.get("id"), "reason": "unknown/missing brand"})
            continue
        url = (row.get("url") or "").strip()
        hostname = urllib.parse.urlsplit(url if "://" in url else "https://" + url).hostname or ""
        parts = app.extract_domain_parts(hostname)
        candidate = app.decode_idna_hostname(parts["domain"])
        ref_parts = app.extract_domain_parts(brand["official_domain"])
        reference = app.decode_idna_hostname(ref_parts["domain"])
        if not candidate:
            skipped.append({"id": row.get("id"), "reason": "no registrable label"})
            continue

        visual = app.visual_distance(candidate, reference)
        unicode_result = homograph_engine.classify_confusable(
            candidate, reference, punycode=app.is_homograph_hostname(hostname)
        )
        lev = visual["levenshtein_distance"]
        jw = visual["jaro_winkler"]
        combined = visual["score"]
        not_exact = candidate.casefold() != reference.casefold()
        evaluated.append({
            "id": row.get("id"),
            "truth": truth,
            "levenshtein": bool(not_exact and lev is not None and lev <= 1),
            "jaro_winkler": bool(not_exact and jw >= 95),
            "combined_visual": bool(not_exact and (combined >= 96 or (lev is not None and lev <= 1 and combined >= 90))),
            "uts39_skeleton": bool(unicode_result["skeleton_match"] and not_exact),
            "unicode_hybrid": bool(
                (unicode_result["skeleton_match"] and not_exact)
                or (not_exact and (combined >= 96 or (lev is not None and lev <= 1 and combined >= 90)))
            ),
        })

    models = ["levenshtein", "jaro_winkler", "combined_visual", "uts39_skeleton", "unicode_hybrid"]
    summary = {
        "evaluated_rows": len(evaluated),
        "skipped_rows": len(skipped),
        "models": {model: confusion(evaluated, model) for model in models},
        "skipped": skipped,
        "unicode_security": app.UNICODE_METADATA,
        "config_fingerprint": app.CONFIG_FINGERPRINT,
    }
    Path(args.output).write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
