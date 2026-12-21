"""Run one check here and print what it finds: `python -m maintenance.local <key>`.

Reads the live platform; writes nothing and sends nothing. Needs gitleaks on PATH (code.dependencies
also trivy; the code checks GITHUB_TOKEN and ZIB_API_KEY). The code checks look at the last --back steps
of each repository; --only NAME (repeatable) limits them to some repositories.
"""
import argparse
import os
from datetime import datetime, timedelta, timezone

from flow.maintenance_flow import own_secrets
from maintenance.config import load_config
from maintenance.context import context_spec
from maintenance.registry import REGISTRY
from maintenance.runner import ROOT, run_checks
from maintenance.sanitize import Sanitizer


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("key")
    parser.add_argument("--hours", type=float, default=24)
    parser.add_argument("--back", type=int, default=3)
    parser.add_argument("--only", action="append")
    args = parser.parse_args(argv)

    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=args.hours)
    cursor = {"window": {"start": start.isoformat(), "end": end.isoformat(), "note": None}}
    spec = REGISTRY.get(args.key)
    if spec and "items" in spec.needs:
        cursor = {"items": {}, "back": args.back, "only": args.only}
    result = run_checks([args.key], load_config(ROOT / "config.yaml"), context_spec(os.environ),
                        cursors={args.key: cursor})[args.key]
    every = result.findings + [f for item in result.items.values() for f in item.findings]
    findings, _ = Sanitizer(own_secrets(os.environ)).findings(every)
    for f in findings:
        print(f"{f.severity} {f.subject}: {f.message}")
    for name, item in result.items.items():
        print(f"{name}: {'ok' if item.ok else item.reason or 'not finished'}")
    print(f"{result.status}, complete: {result.complete}, {len(findings)} findings"
          + (f", {result.error_type}" if result.error_type else ""))


if __name__ == "__main__":
    main()
