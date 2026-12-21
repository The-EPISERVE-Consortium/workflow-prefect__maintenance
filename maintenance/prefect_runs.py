"""Flow runs from the Prefect API."""
from datetime import datetime

from maintenance.findings import Cursor, Examined, Finding, Tested

PAGE = 200


def pages(prefect, path: str, body: dict) -> list:
    found = []
    while True:
        page = prefect.post(path, {**body, "limit": PAGE, "offset": len(found)})
        found += page
        if len(page) < PAGE:
            return found


def parse(value: str) -> datetime:
    return datetime.fromisoformat(value)


def deployment_names(prefect) -> dict:
    return {d["id"]: d["name"] for d in pages(prefect, "/deployments/filter", {})}


def failed_runs(prefect, start: datetime, end: datetime) -> list:
    """Failed or crashed runs with start < end time <= end (the API's bounds are inclusive)."""
    runs = pages(prefect, "/flow_runs/filter", {"sort": "ID_DESC", "flow_runs": {
        "state": {"type": {"any_": ["FAILED", "CRASHED"]}},
        "end_time": {"after_": start.isoformat(), "before_": end.isoformat()}}})
    return [run for run in runs if start < parse(run["end_time"]) <= end]


def completed_after(prefect, deployment_id: str, at: datetime) -> bool:
    return bool(prefect.post("/flow_runs/filter", {"limit": 1, "flow_runs": {
        "deployment_id": {"any_": [deployment_id]}, "state": {"type": {"any_": ["COMPLETED"]}},
        "end_time": {"after_": at.isoformat()}}}))


def failures(ctx, cursor, category: str, wanted, info=()):
    """One finding per deployment whose name `wanted` accepts, then the new watermark."""
    start, end = parse(cursor["window"]["start"]), parse(cursor["window"]["end"])
    names = deployment_names(ctx.prefect)
    groups = {}
    found = 0
    for run in failed_runs(ctx.prefect, start, end):
        name = names.get(run["deployment_id"], f"no deployment ({run['name']})")
        if wanted(name):
            found += 1
            groups.setdefault((name, run["deployment_id"]), []).append(run)
    for (name, deployment_id), runs in sorted(groups.items(), key=lambda g: g[0][0]):
        last = max(runs, key=lambda run: parse(run["end_time"]))
        at = parse(last["end_time"])
        message = f"{len(runs)} failed run(s), last {at:%m-%d %H:%M} UTC ({last['name']})"
        if deployment_id and completed_after(ctx.prefect, deployment_id, at):
            message += ", succeeded since"
        message += f": {(last['state'].get('message') or '')[:500]}"
        yield Finding(category, "failed_runs", "info" if name in info else "warning", name, message)
    failed = {name: len(runs) for (name, _), runs in groups.items()}
    for name in sorted({n for n in names.values() if wanted(n)} | set(failed)):
        count = failed.get(name, 0)
        result = ("info" if name in info else "warning") if count else "ok"
        yield Tested(name, result, f"{count} failed run(s)")
    yield Examined(f"{found} failed runs since {start:%m-%d %H:%M} UTC")
    yield Cursor({"watermark": end.isoformat()})
