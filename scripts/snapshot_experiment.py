#!/usr/bin/env python3
"""Create reproducibility snapshots before a PhishLab experiment."""
import argparse
import hashlib
import json
import os
import platform
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import app  # noqa: E402


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", help="Optional dataset CSV to hash")
    parser.add_argument("--output", default=None)
    args = parser.parse_args()

    experiment_id = app.EXPERIMENT_ID
    out = Path(args.output or ROOT / "results" / experiment_id)
    out.mkdir(parents=True, exist_ok=True)

    payload = {
        "created_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "experiment_id": experiment_id,
        "engine_version": app.APP_VERSION,
        "config_fingerprint": app.CONFIG_FINGERPRINT,
        "experiment_config": app.EXPERIMENT_CONFIG,
        "unicode_security": app.UNICODE_METADATA,
        "idna": app.IDNA_METADATA,
        "protected_brands": app.PROTECTED_BRANDS,
        "runtime": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "git_commit": os.getenv("GIT_COMMIT", "not-provided"),
        },
    }
    if args.dataset:
        dataset = Path(args.dataset)
        payload["dataset"] = {"path": str(dataset), "sha256": sha256(dataset)}

    (out / "config_snapshot.json").write_text(
        json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    packages = []
    for dist_name in [
        "Flask", "requests", "python-Levenshtein", "python-whois",
        "tldextract", "python-dotenv", "gunicorn", "Flask-Limiter", "idna", "regex",
    ]:
        try:
            packages.append(f"{dist_name}=={metadata.version(dist_name)}")
        except metadata.PackageNotFoundError:
            packages.append(f"{dist_name}=NOT_INSTALLED")
    (out / "dependency_snapshot.txt").write_text(
        f"Python=={platform.python_version()}\n" + "\n".join(packages) + "\n",
        encoding="utf-8",
    )
    print(out)


if __name__ == "__main__":
    main()
