#!/usr/bin/env python3
"""Validate PhishLab research CSV before tuning/final testing."""
import argparse
import csv
import hashlib
from collections import Counter, defaultdict
from pathlib import Path

REQUIRED = {"id", "url", "ground_truth", "attack_type", "source", "dataset_split"}
VALID_TRUTH = {"benign", "phishing"}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("csv_file")
    args = parser.parse_args()
    path = Path(args.csv_file)
    raw = path.read_bytes()
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        headers = set(reader.fieldnames or [])
        rows = list(reader)

    missing = sorted(REQUIRED - headers)
    if missing:
        raise SystemExit(f"ERROR missing columns: {', '.join(missing)}")
    if not rows:
        raise SystemExit("ERROR dataset kosong")

    errors, warnings = [], []
    url_seen = {}
    id_seen = set()
    split_counts = Counter()
    truth_counts = Counter()
    attack_counts = Counter()
    brand_splits = defaultdict(set)
    family_splits = defaultdict(set)

    for line, row in enumerate(rows, start=2):
        rid = (row.get("id") or "").strip()
        url = (row.get("url") or "").strip()
        truth = (row.get("ground_truth") or "").strip().lower()
        split = (row.get("dataset_split") or "").strip().lower()
        attack = (row.get("attack_type") or "").strip()
        brand = (row.get("brand") or "").strip().casefold()
        family = (row.get("family_id") or "").strip().casefold()

        if not rid or rid in id_seen:
            errors.append(f"line {line}: id kosong/duplikat: {rid!r}")
        id_seen.add(rid)
        if not url:
            errors.append(f"line {line}: url kosong")
        elif url in url_seen:
            errors.append(f"line {line}: duplicate URL; first seen line {url_seen[url]}")
        else:
            url_seen[url] = line
        if truth not in VALID_TRUTH:
            errors.append(f"line {line}: ground_truth harus benign/phishing")
        if not split:
            errors.append(f"line {line}: dataset_split kosong")
        if not attack:
            warnings.append(f"line {line}: attack_type kosong")
        if brand and split:
            brand_splits[brand].add(split)
        if family and split:
            family_splits[family].add(split)

        split_counts[split or "(empty)"] += 1
        truth_counts[truth or "(empty)"] += 1
        attack_counts[attack or "(empty)"] += 1

    for brand, splits in sorted(brand_splits.items()):
        if len(splits) > 1:
            warnings.append(
                f"brand leakage candidate: {brand!r} appears in splits {sorted(splits)}"
            )
    for family, splits in sorted(family_splits.items()):
        if len(splits) > 1:
            errors.append(
                f"family leakage: {family!r} appears in splits {sorted(splits)}"
            )

    digest = hashlib.sha256(raw).hexdigest()
    print(f"rows={len(rows)}")
    print(f"sha256={digest}")
    print(f"splits={dict(split_counts)}")
    print(f"ground_truth={dict(truth_counts)}")
    print(f"attack_types={dict(attack_counts)}")
    print(f"errors={len(errors)} warnings={len(warnings)}")
    for item in errors:
        print("ERROR:", item)
    for item in warnings:
        print("WARNING:", item)
    if errors:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
