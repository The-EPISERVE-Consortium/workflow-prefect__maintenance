"""One run: read cursors, run checks, sanitize, mail, artifact, save cursors.

"Reported" means the mail was sent or none was needed; only then does a cursor move.
"""
import json
import logging
from dataclasses import dataclass
from datetime import datetime
from typing import Callable
from zoneinfo import ZoneInfo

from maintenance.cursors import CursorStore, StoreError, window
from maintenance.findings import SEVERITIES, Finding
from maintenance.mail import build_message
from maintenance.registry import REGISTRY

log = logging.getLogger("maintenance")
BERLIN = ZoneInfo("Europe/Berlin")
WITHHELD_NIGHTS = 3


@dataclass
class Deps:
    store: CursorStore
    run: Callable  # run_checks(keys, config, spec, cursors=...)
    sanitizer: object  # .findings(list) -> (list, withheld)
    send: Callable
    artifact: Callable
    spec: dict
    now: datetime
    debug: bool = False


def _read(store, keys, now):
    """Cursor values per check. After the first failure the store is not asked again."""
    cursors, nights, notes, down = {}, {}, [], False
    for key in keys:
        mark = seen = None
        needs = REGISTRY[key].needs
        if not down:
            try:
                if "window" in needs:
                    mark = store.watermark(key)
                if "seen" in needs:
                    seen = store.seen(key)
                nights[key] = store.withheld_nights(key)
            except (StoreError, ValueError):
                down = True
        if "seen" in needs:
            cursors[key] = {"seen": seen}
        if "window" in needs:
            w = window(mark, now)
            cursors[key] = {"window": {"start": w.start.isoformat(), "end": w.end.isoformat(), "note": w.note}}
            if w.note:
                notes.append(f"{key}: {w.note}")
    if down:
        notes.append("cursor store not reachable: windows of 24 hours, cursors are not saved")
    return cursors, nights, notes, down


def _failure(key, result, config) -> list:
    if result.status == "ok":
        return []
    message = (f"did not finish within {config.timeout(key)} s" if result.status == "timeout"
               else f"check failed: {result.error_type}")
    spec = REGISTRY[key]
    return [Finding(spec.category, spec.name, "warning", key, message)]


def nightly(config, deps: Deps) -> None:
    keys = [key for key in REGISTRY if config.enabled(key)]
    cursors, nights, notes, store_down = _read(deps.store, keys, deps.now)
    results = deps.run(keys, config, deps.spec, cursors=cursors)

    findings, _ = deps.sanitizer.findings(config.problems)
    withheld, rows, listed = set(), [], {}
    for key in keys:
        result = results[key]
        cleaned, hidden = deps.sanitizer.findings(result.findings + _failure(key, result, config))
        findings += cleaned
        listed[key] = deps.sanitizer.tested(result.tested)
        if hidden:
            withheld.add(key)
            count = nights.get(key, 0) + 1
            if count >= WITHHELD_NIGHTS:
                notes.append(f"{key}: output withheld for {count} nights")
        counts = [sum(f.severity == severity for f in cleaned) for severity in SEVERITIES]
        state = result.status + ("" if result.complete else " (incomplete)")
        rows.append(f"| {key} | {state} | {result.examined or '-'} | " + " | ".join(map(str, counts)) + " |")
        line = f"{key}: {state}"
        log.info("%s, %d findings%s", line, len(cleaned), f", {result.error_type}" if result.error_type else "")
        if deps.debug and result.output:
            shown, _ = deps.sanitizer.findings([Finding("debug", "debug", "info", key, result.output)])
            log.info("%s output:\n%s", key, shown[0].message)

    problems = ["cursor store not reachable"] if store_down else []
    all_clear = deps.now.astimezone(BERLIN).weekday() == 0
    message = build_message(findings, notes, deps.now, all_clear)
    reported = True
    if message is not None:
        try:
            deps.send(message)
        except Exception as exc:
            reported = False
            problems.append(f"mail not sent ({type(exc).__name__})")
    try:
        deps.artifact(_artifact(findings, notes, rows, listed, deps.now))
    except Exception as exc:
        problems.append(f"artifact not created ({type(exc).__name__})")

    if reported and not store_down:  # after a failed read nothing is written
        problems += _save(deps.store, keys, results, nights, withheld)
    if problems:
        raise RuntimeError("; ".join(problems))


def _save(store, keys, results, nights, withheld) -> list:
    """Each cursor on its own; one that cannot be saved repeats its events next time."""
    problems = []
    for key in keys:
        result = results[key]
        try:
            count = nights[key] + 1 if key in withheld else 0
            if count != nights[key]:
                store.set_withheld_nights(key, count)
            if result.complete and key not in withheld and result.cursor:
                if "watermark" in result.cursor:
                    store.set_watermark(key, datetime.fromisoformat(result.cursor["watermark"]))
                if "seen" in result.cursor:
                    store.set_seen(key, result.cursor["seen"])
        except (StoreError, ValueError):
            problems.append(f"cursor of {key} not saved")
    return problems


def _cell(text: str) -> str:
    return " ".join(text.replace("|", "/").split())[:300]


def _tested(listed: dict) -> list:
    """Every item looked at, by category and check; what is not ok comes first."""
    order = {result: n for n, result in enumerate((*SEVERITIES, "skipped", "ok"))}
    out, category = ["", "## Tested"], None
    for key in sorted(listed):
        items = sorted(listed[key], key=lambda i: (order.get(i.result, 0), i.subject))
        if REGISTRY[key].category != category:
            category = REGISTRY[key].category
            out += ["", f"### {category}"]
        out += ["", f"#### {key} ({len(items)})", ""]
        if not items:
            out.append("nothing to test")
            continue
        out += ["| Item | Result | Detail |", "|---|---|---|"]
        out += [f"| {_cell(i.subject)} | {i.result} | {_cell(i.detail)} |" for i in items]
    return out


def _artifact(findings, notes, rows, listed, now) -> str:
    out = [f"# Maintenance {now:%Y-%m-%d %H:%M} UTC", "",
           "| Check | Status | Examined | " + " | ".join(SEVERITIES) + " |",
           "|---" * (3 + len(SEVERITIES)) + "|"]
    out += rows + [""] + [f"- note: {note}" for note in notes] + [""]
    if findings:
        out += ["```json", json.dumps([f.to_dict() for f in findings], indent=2), "```"]
    else:
        out.append("no findings")
    out += _tested(listed)
    return "\n".join(out) + "\n"


def send_test_mail(send, now: datetime) -> None:
    message = build_message([], ["maintenance test: this mail proves that sending works"], now, False)
    message.replace_header("Subject", f"[EPISERVE maintenance] {now:%Y-%m-%d}: maintenance test")
    send(message)
