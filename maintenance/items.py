"""Checks that work through items: their order, the 7-day rule and what is saved per item.

A record: item, first and last attempt, last success (Unix seconds), saved state, the unit that
failed last and how often, and since when the item is no longer listed.
"""
import time

from maintenance.cursors import item_mark
from maintenance.findings import ItemDone, Items, ItemStart

STALE_DAYS = 7
PARTIAL = "partial"  # an item looked at, but not all of it
DAY = 86400


class ItemError(Exception):
    """An item that could not be checked; the text goes into the report."""


def loop(names: list, cursor: dict, deadline: float, finding, check_item):
    """The item loop of a check. finding(severity, subject, message) makes the check's own notes;
    check_item(name, record) yields an item's lines and returns False if it did not succeed."""
    if only := cursor.get("only"):
        names = [name for name in names if name in only or name.split(":")[0] in only]
    records = cursor.get("items", {})
    yield Items(tuple(names))
    for item, days in stale(names, records, int(time.time())):
        yield finding("warning", item, f"not checked successfully for {days} days")
    queue = order(names, records)
    for n, name in enumerate(queue):
        if time.monotonic() >= deadline:
            yield finding("info", "run", f"not checked in this run: {', '.join(queue[n:])}")
            return
        yield ItemStart(name)
        try:
            ok = yield from check_item(name, records.get(item_mark(name)))
        except ItemError as exc:
            yield ItemDone(name, False, str(exc))
            continue
        if ok == PARTIAL:
            yield ItemDone(name, False, "partly checked")
        else:
            yield ItemDone(name, ok is not False)


def _empty(item: str) -> dict:
    return {"item": item, "first": None, "last": None, "success": None, "absent_since": None,
            "absent_reported": False, "state": None, "failed_at": None, "failures": 0}


def order(items: list, records: dict) -> list:
    """Never attempted first, then the oldest attempt. `records` is by mark."""
    return sorted(items, key=lambda item: records.get(item_mark(item), {}).get("last") or 0)


def stale(items: list, records: dict, now: int, days: int = STALE_DAYS) -> list:
    """(item, age in days) of items without a success for that long."""
    found = []
    for item in items:
        record = records.get(item_mark(item), {})
        since = record.get("success") or record.get("first")
        if since and now - since > days * DAY:
            found.append((item, (now - since) // DAY))
    return found


def _ahead(unit: dict, state: dict | None) -> bool:
    """Is the unit at or ahead of the saved position, so that it will be attempted again?"""
    if state is None:
        return True
    if state["checkpoint"] != unit["checkpoint"]:
        return False
    if state["step"] is None:  # between steps: the unit is in a step not yet started
        return True
    same = all(state[key] == unit[key] for key in ("step", "upstream", "fingerprint"))
    # listing a step's units comes before every position and is repeated every night
    return same and (unit["position"] < 0 or state["position"] <= unit["position"])


def saved(record: dict | None, item: str, result, now: int, reported: bool, withheld: bool) -> dict:
    """The record after a run. Attempts always count; progress only once it is reported."""
    new = dict(record or _empty(item))
    if result is None:
        return new
    if result.started:
        new["first"] = new["first"] or now
        new["last"] = now
    if result.failed_unit:
        new["failures"] = new["failures"] + 1 if new["failed_at"] == result.failed_unit else 1
        new["failed_at"] = result.failed_unit
    if reported and not withheld:
        if result.state is not None:
            new["state"] = result.state
        if result.ok:
            new["success"] = now
    if new["failed_at"] and not _ahead(new["failed_at"], new["state"]):
        new["failed_at"], new["failures"] = None, 0
    return new
