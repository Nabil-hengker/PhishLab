#!/usr/bin/env python3
"""Evaluate PhishLab batch CSV against independent ground truth.

Default binary mapping:
- AMAN, PERINGATAN -> benign
- MENCURIGAKAN, BAHAYA -> phishing
- rows with error/error_type or unknown status -> unresolved

The evaluator reports both all resolved rows and COMPLETE-evidence rows so API/
WHOIS availability cannot silently disappear inside a single accuracy number.
"""

import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

BENIGN_LABELS = {"benign", "safe", "legitimate", "legit", "normal", "0"}
PHISHING_LABELS = {"phishing", "phish", "malicious", "fraud", "1"}
STATUS_TO_BINARY = {
    "AMAN": "benign",
    "PERINGATAN": "benign",
    "MENCURIGAKAN": "phishing",
    "BAHAYA": "phishing",
}


def normalize_truth(value):
    text = (value or "").strip().lower()
    if text in BENIGN_LABELS:
        return "benign"
    if text in PHISHING_LABELS:
        return "phishing"
    return None


def safe_div(numerator, denominator):
    return numerator / denominator if denominator else 0.0


def as_bool(value):
    return str(value or "").strip().lower() in {"1", "true", "yes", "y", "available"}


def metrics_from_counts(tp, tn, fp, fn):
    evaluated = tp + tn + fp + fn
    accuracy = safe_div(tp + tn, evaluated)
    precision = safe_div(tp, tp + fp)
    recall = safe_div(tp, tp + fn)
    specificity = safe_div(tn, tn + fp)
    f1 = safe_div(2 * precision * recall, precision + recall)
    return {
        "evaluated": evaluated,
        "TP": tp,
        "TN": tn,
        "FP": fp,
        "FN": fn,
        "accuracy": accuracy,
        "precision": precision,
        "recall_sensitivity": recall,
        "specificity": specificity,
        "f1_score": f1,
        "false_positive_rate": safe_div(fp, fp + tn),
        "false_negative_rate": safe_div(fn, fn + tp),
    }


def update_confusion(counter, truth, predicted):
    if truth == "phishing" and predicted == "phishing":
        counter["TP"] += 1
        return "TP"
    if truth == "benign" and predicted == "benign":
        counter["TN"] += 1
        return "TN"
    if truth == "benign" and predicted == "phishing":
        counter["FP"] += 1
        return "FP"
    counter["FN"] += 1
    return "FN"


def evaluate(rows):
    counts = Counter()
    complete_counts = Counter()
    unresolved = 0
    unknown_truth = 0
    status_counts = Counter()
    state_counts = Counter()
    homograph_type_counts = Counter()
    error_counts = Counter()
    coverage_totals = Counter()
    per_attack = defaultdict(Counter)
    evaluated_rows = []

    coverage_fields = {
        "unicode_local": "coverage_unicode_local",
        "domain_structure": "coverage_domain_structure",
        "redirect": "coverage_redirect",
        "virustotal": "coverage_virustotal",
        "whois": "coverage_whois",
    }

    for row in rows:
        truth = normalize_truth(row.get("ground_truth") or row.get("label"))
        status = (row.get("status") or "").strip().upper()
        analysis_state = (row.get("analysis_state") or "UNKNOWN").strip().upper()
        error_type = (row.get("error_type") or "").strip()
        error_text = (row.get("error") or "").strip()
        attack_type = (row.get("attack_type") or "unspecified").strip() or "unspecified"
        homograph_type = (row.get("homograph_type") or "").strip()

        status_counts[status or "(empty)"] += 1
        state_counts[analysis_state] += 1
        if homograph_type:
            homograph_type_counts[homograph_type] += 1
        for label, field in coverage_fields.items():
            if as_bool(row.get(field)):
                coverage_totals[label] += 1

        if truth is None:
            unknown_truth += 1
            outcome = "UNKNOWN_TRUTH"
            predicted = None
        elif error_type or error_text or status not in STATUS_TO_BINARY:
            unresolved += 1
            outcome = "UNRESOLVED"
            predicted = None
            error_counts[error_type or "UNSPECIFIED_ERROR"] += 1
        else:
            predicted = STATUS_TO_BINARY[status]
            outcome = update_confusion(counts, truth, predicted)
            update_confusion(per_attack[attack_type], truth, predicted)
            if analysis_state == "COMPLETE":
                update_confusion(complete_counts, truth, predicted)

        enriched = dict(row)
        enriched["normalized_ground_truth"] = truth or ""
        enriched["predicted_binary"] = predicted or ""
        enriched["evaluation_outcome"] = outcome
        evaluated_rows.append(enriched)

    all_metrics = metrics_from_counts(
        counts["TP"], counts["TN"], counts["FP"], counts["FN"]
    )
    complete_metrics = metrics_from_counts(
        complete_counts["TP"], complete_counts["TN"], complete_counts["FP"], complete_counts["FN"]
    )
    evaluated = all_metrics["evaluated"]
    total_with_truth = evaluated + unresolved
    all_metrics["scan_success_rate"] = safe_div(evaluated, total_with_truth)

    processing_times = []
    for row in rows:
        try:
            value = float(row.get("processing_time_ms") or "")
        except ValueError:
            continue
        if value >= 0:
            processing_times.append(value)

    processing_summary = {}
    if processing_times:
        ordered = sorted(processing_times)
        n = len(ordered)
        mid = n // 2
        median = ordered[mid] if n % 2 else (ordered[mid - 1] + ordered[mid]) / 2
        processing_summary = {
            "count": n,
            "mean_ms": sum(ordered) / n,
            "median_ms": median,
            "min_ms": ordered[0],
            "max_ms": ordered[-1],
        }

    attack_metrics = {}
    for attack_type, c in sorted(per_attack.items()):
        attack_metrics[attack_type] = metrics_from_counts(c["TP"], c["TN"], c["FP"], c["FN"])

    denominator = len(rows) or 1
    coverage = {
        name: {
            "available": coverage_totals[name],
            "total_rows": len(rows),
            "rate": coverage_totals[name] / denominator,
        }
        for name in coverage_fields
    }

    summary = {
        "mapping": STATUS_TO_BINARY,
        "counts": {
            "rows": len(rows),
            "evaluated": evaluated,
            "unresolved": unresolved,
            "unknown_ground_truth": unknown_truth,
            "TP": counts["TP"],
            "TN": counts["TN"],
            "FP": counts["FP"],
            "FN": counts["FN"],
        },
        "metrics": all_metrics,
        "complete_evidence_metrics": complete_metrics,
        "evidence_coverage": coverage,
        "analysis_state_distribution": dict(state_counts),
        "status_distribution": dict(status_counts),
        "homograph_type_distribution": dict(homograph_type_counts),
        "metrics_by_attack_type": attack_metrics,
        "error_distribution": dict(error_counts),
        "processing_time": processing_summary,
        "notes": [
            "Ground truth harus independen dari VirusTotal bila VirusTotal dipakai sebagai feature PhishLab.",
            "Gunakan complete_evidence_metrics sebagai sensitivity analysis, bukan untuk mengganti hasil utama secara post-hoc.",
        ],
    }
    return summary, evaluated_rows


def main():
    parser = argparse.ArgumentParser(description="Evaluate PhishLab batch results.")
    parser.add_argument("csv_file", help="Exported PhishLab batch CSV")
    parser.add_argument(
        "--output-prefix",
        default="phishlab_evaluation",
        help="Prefix for JSON and enriched CSV outputs",
    )
    args = parser.parse_args()

    input_path = Path(args.csv_file)
    with input_path.open("r", encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    if not rows:
        raise SystemExit("CSV tidak memiliki data.")

    summary, evaluated_rows = evaluate(rows)
    json_path = Path(f"{args.output_prefix}_summary.json")
    csv_path = Path(f"{args.output_prefix}_rows.csv")
    json_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")

    fieldnames = list(evaluated_rows[0].keys())
    with csv_path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(evaluated_rows)

    print(json.dumps(summary, indent=2, ensure_ascii=False))
    print(f"\nSaved: {json_path}")
    print(f"Saved: {csv_path}")


if __name__ == "__main__":
    main()
