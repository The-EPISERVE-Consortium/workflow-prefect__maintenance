"""Read-only, sequential review evaluation. No Prefect, GitHub or mail writes."""
import argparse
import io
import json
import os
import time
import sys
from contextlib import redirect_stderr
from pathlib import Path

from checks import code
from maintenance import review
from maintenance.config import load_config
from maintenance.diffs import parse
from maintenance.git import Git
from maintenance.sanitize import Sanitizer
from maintenance.steps import UnitError

ROOT = Path(__file__).resolve().parents[1]
TABLE = "src/episerve_specs/specs/fdo/table_schema.py"
CASES = {
    "missing-fields": ("092b548e2fb35f20c6006032bb1514be3699a79b", TABLE, {80}),
    "empty-columns": ("33f24560b53eb22563c9f4b6bb8ec362e381c6a1", TABLE, {88}),
    "debug-gate": ("1b2ff6ebb05fc86da6e0b60ed08ff5fb817a1744", "maintenance/llm.py", set()),
    "privacy": ("fixture", "events.py", {3}),
    "redacted": ("fixture", "events.py", set()),
}


def prepare(case, specs, cfg):
    sha, path, expected = CASES[case]
    git = Git(specs if path == TABLE else ROOT, {}, 3600)
    name = "security" if sha == "fixture" else "documentation"
    spec = cfg["reviews"][name]
    if sha == "fixture":
        value = "patient_email" if expected else "'[redacted]'"
        diff = ("diff --git a/events.py b/events.py\n@@ -1,2 +1,3 @@\n"
                " def notify(patient_email):\n     send_notification(patient_email)\n"
                f"+    public_activity_log.write({value})\n")
        calls = [(sha, path, parse(diff)[0].hunks, "")]
    else:
        changes = code._changes(git, git.parent(sha), sha, None)
        calls, left = code._cut(git, "bench", changes, cfg)
        calls = [c for c in calls if c[1] == path]
        if not calls:
            raise ValueError(f"{case} unavailable: {left}")
    return git, name, list(review.plan(git, calls, spec, cfg, []))


def measure(case, specs, cfg, key):
    git, name, units = prepare(case, specs, cfg)
    sha, path, expected = CASES[case]
    log = io.StringIO()
    result, calls, seen = [], [0], set()
    started = time.monotonic()
    failures = 0
    with redirect_stderr(log):
        for commit, file, hunks, _, target in units:
            try:
                result.extend(code._review(git, "bench", name, cfg["reviews"][name], cfg, key, sha,
                                           commit, file, hunks, set(), code._noter("review_problems"),
                                           calls, target, git.deadline, seen))
            except UnitError:
                failures += 1
    elapsed = time.monotonic() - started
    metrics = [json.loads(line) for line in log.getvalue().splitlines() if line.startswith('{"event": "llm_call"')]
    clean, withheld = Sanitizer([key]).findings(result)
    findings = [f for f in clean if f.check.startswith("llm_review.")]
    hits = [f for f in findings if any(f.subject.endswith(f" {path}:new{n}") for n in expected)]
    return dict(case=case, review=name, units=len(units), calls=calls[0], failures=failures,
                missed=int(bool(expected) and not hits),
                known_false_positives=sum(
                    (case == "debug-gate" and f.subject.endswith(" README.md:43")) or case == "redacted"
                    for f in findings),
                seconds=round(elapsed, 2), expected=int(bool(expected)), matched=int(bool(hits)),
                unmatched=len(findings) - int(bool(hits)), withheld=withheld,
                fallback=sum(m["without_thinking"] for m in metrics), requests=metrics,
                findings=[f.to_dict() for f in clean])


def summary(rows):
    for name in sorted({r["review"] for r in rows}):
        group = [r for r in rows if r["review"] == name]
        requests = [m for r in group for m in r["requests"]]
        totals = {k: sum(row[k] for row in group) for k in (
            "expected", "matched", "missed", "unmatched", "known_false_positives", "failures",
            "units", "calls", "fallback")}
        totals.update(review=name, cases=len(group), seconds=round(sum(r["seconds"] for r in group), 2),
                      requests_without_usage=sum(m["completion_tokens"] is None for m in requests))
        for key in ("prompt_tokens", "completion_tokens", "reasoning_tokens"):
            totals[key] = sum(m[key] or 0 for m in requests)
        yield totals


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--specs", type=Path, default=ROOT.parent / "episerve_specs")
    parser.add_argument("--case", action="append", choices=CASES)
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--baseline", action="store_true", help="use pre-change prompts and settings")
    parser.add_argument("--temperature", type=float)
    args = parser.parse_args()
    cfg = load_config(ROOT / "config.yaml").settings("code.llm_review")
    if args.baseline:
        cfg.update(stream=False, temperature=0, require_evidence=False)
        cfg["reviews"]["documentation"] = dict(context=["README.md", "CLAUDE.md"], question=(
            "Is the documentation in the repository (README, CLAUDE.md, docstrings) still correct "
            "after this change? Name each statement the change makes wrong."))
        cfg["reviews"]["security"]["question"] = cfg["reviews"]["security"]["question"].split("?")[0] + "?"
    if args.temperature is not None:
        cfg["temperature"] = args.temperature
    key = os.environ.pop(cfg.get("key_env", "ZIB_API_KEY"), "")
    if not key:
        parser.error("set the model API key")
    rows = []
    for run in range(args.repeat):
        for case in args.case or CASES:
            row = measure(case, args.specs, cfg, key)
            rows.append(row)
            print(json.dumps(dict(row, run=run+1, baseline=args.baseline, temperature=cfg["temperature"])), flush=True)
    for totals in summary(rows):
        print(json.dumps(totals), file=sys.stderr)


if __name__ == "__main__":
    main()
