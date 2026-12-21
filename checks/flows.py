"""Failed and stuck runs of the other flows."""
from datetime import datetime, timedelta, timezone

from maintenance.findings import Examined, Finding, Tested
from maintenance.prefect_runs import deployment_names, failures, pages, parse
from maintenance.registry import check

STUCK = timedelta(hours=6)


@check("flows", "failed_runs", needs=("window",))
def failed_runs(ctx, settings, cursor):
    yield from failures(ctx, cursor, "flows", lambda name: not name.startswith("download__"),
                        info=settings.get("info_deployments", []))


@check("flows", "stuck_runs")
def stuck_runs(ctx, settings, cursor):
    """Pending or Running for over 6 h, or Late by over 6 h."""
    limit = datetime.now(timezone.utc) - STUCK
    names, seen = deployment_names(ctx.prefect), 0
    for state, since_of in (({"type": {"any_": ["PENDING", "RUNNING"]}}, lambda r: r["state"]["timestamp"]),
                            ({"name": {"any_": ["Late"]}}, lambda r: r["expected_start_time"])):
        for run in pages(ctx.prefect, "/flow_runs/filter", {"sort": "ID_DESC", "flow_runs": {"state": state}}):
            seen += 1
            since = parse(since_of(run))
            name = names.get(run["deployment_id"], "no deployment")
            what = f"{run['state']['name']} since {since:%m-%d %H:%M} UTC"
            if since < limit:
                yield Finding("flows", "stuck_runs", "warning", name, f"run {run['name']} {what}")
            yield Tested(f"{name} / {run['name']}", "warning" if since < limit else "ok", what)
    yield Examined(f"{seen} pending, running or late runs")
