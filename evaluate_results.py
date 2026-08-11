#!/usr/bin/env python3
"""Evaluate PhishLab batch CSV against ground truth without external packages.

Default binary mapping for research evaluation:
- AMAN, PERINGATAN -> benign
- MENCURIGAKAN, BAHAYA -> phishing
- rows with error/error_type or unknown status -> unresolved

Usage:
    python evaluate_results.py phishlab_batch_results.csv
    python evaluate_results.py results.csv --output-prefix final_eval
"""

import argparse
import csv
import json
from collections import Counter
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


def evaluate(rows):
    tp = tn = fp = fn = 0
    unresolved = 0
    unknown_truth = 0
    status_counts = Counter()
    error_counts = Counter()
    evaluated_rows = []

    for row in rows:
        truth = normalize_truth(row.get("ground_truth") or row.get("label"))
        status = (row.get("status") or "").strip().upper()
        error_type = (row.get("error_type") or "").strip()
        error_text = (row.get("error") or "").strip()
        status_counts[status or "(empty)"] += 1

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
            if truth == "phishing" and predicted == "phishing":
                tp += 1
                outcome = "TP"
            elif truth == "benign" and predicted == "benign":
                tn += 1
                outcome = "TN"
            elif truth == "benign" and predicted == "phishing":
                fp += 1
                outcome = "FP"
            else:
                fn += 1
                outcome = "FN"

        enriched = dict(row)
        enriched["normalized_ground_truth"] = truth or ""
        enriched["predicted_binary"] = predicted or ""
        enriched["evaluation_outcome"] = outcome
        evaluated_rows.append(enriched)

    evaluated = tp + tn + fp + fn
    total_with_truth = evaluated + unresolved
    accuracy = safe_div(tp + tn, evaluated)
    precision = safe_div(tp, tp + fp)
    recall = safe_div(tp, tp + fn)
    specificity = safe_div(tn, tn + fp)
    f1 = safe_div(2 * precision * recall, precision + recall)
    fpr = safe_div(fp, fp + tn)
    fnr = safe_div(fn, fn + tp)
    scan_success_rate = safe_div(evaluated, total_with_truth)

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

    summary = {
        "mapping": STATUS_TO_BINARY,
        "counts": {
            "rows": len(rows),
            "evaluated": evaluated,
            "unresolved": unresolved,
            "unknown_ground_truth": unknown_truth,
            "TP": tp,
            "TN": tn,
            "FP": fp,
            "FN": fn,
        },
        "metrics": {
            "accuracy": accuracy,
            "precision": precision,
            "recall_sensitivity": recall,
            "specificity": specificity,
            "f1_score": f1,
            "false_positive_rate": fpr,
            "false_negative_rate": fnr,
            "scan_success_rate": scan_success_rate,
        },
        "status_distribution": dict(status_counts),
        "error_distribution": dict(error_counts),
        "processing_time": processing_summary,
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
        reader = csv.DictReader(handle)
        rows = list(reader)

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
