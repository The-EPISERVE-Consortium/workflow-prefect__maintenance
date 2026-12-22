"""One run: read cursors, run checks, sanitize, mail, artifact, save cursors.

"Reported" means the mail was sent or none was needed; only then does a cursor move.
"""
import json
import logging
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Callable
from zoneinfo import ZoneInfo

from maintenance.cursors import CursorStore, StoreError, item_mark, window
from maintenance.findings import SEVERITIES, Finding
from maintenance.items import saved
from maintenance.mail import build_message
from maintenance.registry import REGISTRY

log = logging.getLogger("maintenance")
BERLIN = ZoneInfo("Europe/Berlin")
# the artifact can be read without a login; where code is weak or a secret may lie goes by mail only
MAIL_ONLY = "code"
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
        records = {}
        needs = REGISTRY[key].needs
        if not down:
            try:
                if "window" in needs:
                    mark = store.watermark(key)
                if "seen" in needs:
                    seen = store.seen(key)
                if "items" in needs:
                    records = store.items(key)
                nights[key] = store.withheld_nights(key)
            except (StoreError, ValueError):
                down = True
        if "seen" in needs:
            cursors[key] = {"seen": seen}
        if "items" in needs:
            cursors[key] = {"items": records}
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


def _not_reached(key, result) -> list:
    """A check that was ended cannot say what it did not get to."""
    if result.status == "ok" or not result.item_names:
        return []
    names = [n for n in result.item_names if not (n in result.items and result.items[n].started)]
    spec = REGISTRY[key]
    if not names:
        return []
    return [Finding(spec.category, spec.name, "info", "run", f"not checked in this run: {', '.join(names)}")]


def _item_findings(result, sanitizer) -> tuple:
    """(findings, tested, names of items with withheld output) of a check's items, each on its own."""
    findings, tested, hidden = [], [], set()
    for name, item in result.items.items():
        cleaned, withheld = sanitizer.findings(item.findings)
        findings += cleaned
        tested += sanitizer.tested(item.tested)
        if withheld:
            hidden.add(name)
    return findings, tested, hidden


def _absent(key, result, records, sanitizer, now, paused_reviews=()) -> tuple:
    """Records of items no longer listed: (new records by mark, findings, marks whose finding is clean)."""
    changed, findings, shown = {}, [], set()
    if result.item_names is None:  # the listing did not get that far
        return changed, findings, shown
    listed = {item_mark(name) for name in result.item_names}
    spec = REGISTRY[key]
    for mark, record in records.items():
        if paused_reviews and record["item"].rsplit(":", 1)[-1] in paused_reviews:
            continue  # Paused reviews retain their checkpoints without a disappearance alert.
        if not record.get("state"):
            continue  # no checkpoint to keep: an image that was replaced, say
        if mark in listed:
            if record.get("absent_since"):
                changed[mark] = {**record, "absent_since": None, "absent_reported": False}
            continue
        changed[mark] = {**record, "absent_since": record.get("absent_since") or now}
        if not record.get("absent_reported"):
            cleaned, withheld = sanitizer.findings([Finding(
                spec.category, spec.name, "info", record["item"], "no longer listed; its checkpoint is kept")])
            findings += cleaned
            if not withheld:
                shown.add(mark)
    return changed, findings, shown


def _save_items(store, key, result, records, absent, shown, hidden, now, reported) -> list:
    failed = False
    names = {item_mark(name): name for name in result.items}
    for mark in {*names, *absent}:
        old = records.get(mark)
        item = names.get(mark) or old["item"]
        new = saved(absent.get(mark, old), item, result.items.get(item), now, reported, item in hidden)
        if reported and mark in shown:
            new["absent_reported"] = True
        if new == (old or saved(None, item, None, now, reported, False)):
            continue
        try:
            store.set_item(key, item, new)
        except (StoreError, ValueError):
            failed = True
    return [f"items of {key} not saved"] if failed else []


def nightly(config, deps: Deps) -> None:
    keys = [key for key in REGISTRY if config.enabled(key)]
    cursors, nights, notes, store_down = _read(deps.store, keys, deps.now)
    results = deps.run(keys, config, deps.spec, cursors=cursors)

    findings, _ = deps.sanitizer.findings(config.problems)
    withheld, rows, listed = set(), [], {}
    now, items = int(deps.now.timestamp()), {}
    for key in keys:
        result = results[key]
        cleaned, hidden = deps.sanitizer.findings(
            result.findings + _failure(key, result, config) + _not_reached(key, result))
        listed[key] = deps.sanitizer.tested(result.tested)
        if "items" in REGISTRY[key].needs:
            found, tested, hidden_items = _item_findings(result, deps.sanitizer)
            reviews = config.settings(key).get("reviews", {}) if key == "code.llm_review" else {}
            paused = {name for name, spec in reviews.items() if not spec.get("enabled", True)}
            absent, gone, shown = _absent(key, result, cursors[key]["items"], deps.sanitizer, now, paused)
            cleaned, hidden = cleaned + found + gone, hidden or bool(hidden_items)
            listed[key] += tested
            items[key] = (absent, shown, hidden_items)
        findings += cleaned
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

    if not store_down:  # after a failed read nothing is written
        if reported:
            problems += _save(deps.store, keys, results, nights, withheld)
        for key, (absent, shown, hidden_items) in items.items():
            problems += _save_items(deps.store, key, results[key], cursors[key]["items"], absent, shown,
                                    hidden_items, now, reported)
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
        if REGISTRY[key].category == MAIL_ONLY:  # which items were looked at, not what was found
            items = sorted((replace(i, result=i.result if i.result in ("ok", "skipped") else "see mail",
                                    detail=i.detail if i.result in ("ok", "skipped") else "") for i in items),
                           key=lambda i: i.subject)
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
    if any(f.category == MAIL_ONLY for f in findings):
        out += ["findings of the code checks are only in the mail", ""]
        findings = [f for f in findings if f.category != MAIL_ONLY]
        if not findings:
            out.append("no other findings")
    if findings:
        out += ["```json", json.dumps([f.to_dict() for f in findings], indent=2), "```"]
    elif "no other findings" not in out:
        out.append("no findings")
    out += _tested(listed)
    return "\n".join(out) + "\n"


def send_test_mail(send, now: datetime) -> None:
    message = build_message([], ["maintenance test: this mail proves that sending works"], now, False)
    message.replace_header("Subject", f"[EPISERVE maintenance] {now:%Y-%m-%d}: maintenance test")
    send(message)
