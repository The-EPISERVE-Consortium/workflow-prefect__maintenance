"""Datasets the download no longer updates, by the record's kernel.modified."""
from datetime import datetime, timedelta, timezone

import requests

from maintenance.context import Unreachable
from maintenance.findings import Examined, Finding, Incomplete, Tested
from maintenance.registry import check

WEEKLY_DAYS = 8


@check("datasets", "stale")
def stale(ctx, settings, cursor):
    weekly, static = set(settings.get("weekly", [])), set(settings.get("static", []))
    limits = settings.get("limits") or {}  # qid: days, for any other rhythm
    now = datetime.now(timezone.utc)

    def warn(subject, message):
        return Finding("datasets", "stale", "warning", subject, message)

    records = skipped = 0
    for dataset in ctx.catalog.datasets():
        qid, title = dataset["name"], dataset.get("title", "")
        if qid in static:
            yield Tested(qid, "skipped", f"{title}: static")
            skipped += 1
            continue
        records += 1
        try:
            record = ctx.doip.record(qid)
        except (requests.RequestException, ValueError, Unreachable) as exc:
            if isinstance(exc, Unreachable) and ctx.doip.dead:
                raise  # the server is gone, not just this request
            yield warn(qid, f"record not readable ({type(exc).__name__})")
            yield Tested(qid, "warning", f"{title}: record not readable")
            yield Incomplete("a record could not be read")
            continue
        try:
            modified = datetime.fromisoformat(record["kernel"]["modified"])
        except (KeyError, TypeError, ValueError):
            yield warn(qid, "record has no readable kernel.modified")
            yield Tested(qid, "warning", f"{title}: no readable kernel.modified")
            continue
        limit = limits.get(qid) or (WEEKLY_DAYS if qid in weekly else settings.get("max_age_days", 2))
        late = now - modified > timedelta(days=limit)
        if late:
            yield warn(qid, f"not updated since {modified:%Y-%m-%d} (limit {limit} days)")
        yield Tested(qid, "warning" if late else "ok",
                     f"{title}: updated {modified:%Y-%m-%d}, limit {limit} days")
    yield Examined(f"{records} records, {skipped} static skipped")
