"""Datasets the download no longer updates, by the record's kernel.modified."""
from datetime import datetime, timedelta, timezone

import requests

from maintenance.findings import Finding, Incomplete
from maintenance.registry import check

WEEKLY_DAYS = 8


@check("datasets", "stale")
def stale(ctx, settings, cursor):
    weekly, static = set(settings.get("weekly", [])), set(settings.get("static", []))
    limits = settings.get("limits") or {}  # qid: days, for any other rhythm
    now = datetime.now(timezone.utc)

    def warn(subject, message):
        return Finding("datasets", "stale", "warning", subject, message)

    for dataset in ctx.catalog.datasets():
        qid = dataset["name"]
        if qid in static:
            continue
        try:
            record = ctx.doip.record(qid)
        except (requests.RequestException, ValueError) as exc:
            yield warn(qid, f"record not readable ({type(exc).__name__})")
            yield Incomplete("a record could not be read")
            continue
        try:
            modified = datetime.fromisoformat(record["kernel"]["modified"])
        except (KeyError, TypeError, ValueError):
            yield warn(qid, "record has no readable kernel.modified")
            continue
        limit = limits.get(qid) or (WEEKLY_DAYS if qid in weekly else settings.get("max_age_days", 2))
        if now - modified > timedelta(days=limit):
            yield warn(qid, f"not updated since {modified:%Y-%m-%d} (limit {limit} days)")
