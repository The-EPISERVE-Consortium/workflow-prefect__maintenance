"""Failed dataset downloads."""
from maintenance.prefect_runs import failures
from maintenance.registry import check


@check("downloads", "failed_runs", needs=("window",))
def failed_runs(ctx, settings, cursor):
    yield from failures(ctx, cursor, "downloads", lambda name: name.startswith("download__"))
