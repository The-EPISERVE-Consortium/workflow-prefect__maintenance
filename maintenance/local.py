"""Run one check here and print what it finds: `python -m maintenance.local <key>`.

Reads the live platform; writes nothing and sends nothing. Needs gitleaks on PATH.
"""
import argparse
import os
from datetime import datetime, timedelta, timezone

from maintenance.config import load_config
from maintenance.context import context_spec
from maintenance.runner import ROOT, run_checks
from maintenance.sanitize import Sanitizer


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("key")
    parser.add_argument("--hours", type=float, default=24)
    args = parser.parse_args(argv)

    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=args.hours)
    cursor = {"window": {"start": start.isoformat(), "end": end.isoformat(), "note": None}}
    result = run_checks([args.key], load_config(ROOT / "config.yaml"), context_spec(os.environ),
                        cursors={args.key: cursor})[args.key]
    findings, _ = Sanitizer([]).findings(result.findings)
    for f in findings:
        print(f"{f.severity} {f.subject}: {f.message}")
    print(f"{result.status}, complete: {result.complete}, {len(findings)} findings"
          + (f", {result.error_type}" if result.error_type else ""))


if __name__ == "__main__":
    main()
