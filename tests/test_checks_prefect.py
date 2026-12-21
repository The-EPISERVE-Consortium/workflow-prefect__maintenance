from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
import requests

from checks import downloads, flows
from maintenance.findings import Cursor, Finding

NOW = datetime.now(timezone.utc).replace(microsecond=0)
START = NOW - timedelta(hours=24)
CURSOR = {"window": {"start": START.isoformat(), "end": NOW.isoformat(), "note": None}}
NAMES = ["download__a", "sync", "model-runner"]


def iso(at):
    return at.isoformat().replace("+00:00", "Z")


def run(deployment, state="FAILED", end=None, start=None, name="r", since=None, state_name=None, due=None):
    return {"id": name, "name": name, "deployment_id": deployment, "start_time": start and iso(start),
            "end_time": end and iso(end), "expected_start_time": due and iso(due),
            "state": {"type": state, "name": state_name or state.title(), "message": "boom",
                      "timestamp": iso(since or end or NOW)}}


class Prefect:
    """The filters the checks use, with the API's inclusive bounds and paging."""

    def __init__(self, runs, fail_offset=None):
        self.runs, self.fail_offset = runs, fail_offset

    def post(self, path, body):
        offset, limit = body.get("offset", 0), body["limit"]
        if path == "/deployments/filter":
            return [{"id": n, "name": n} for n in NAMES][offset:offset + limit]
        if self.fail_offset is not None and offset >= self.fail_offset:
            raise requests.HTTPError("500")
        f = body["flow_runs"]
        found = self.runs
        if "type" in f.get("state", {}):
            found = [r for r in found if r["state"]["type"] in f["state"]["type"]["any_"]]
        if "name" in f.get("state", {}):
            found = [r for r in found if r["state"]["name"] in f["state"]["name"]["any_"]]
        if "deployment_id" in f:
            found = [r for r in found if r["deployment_id"] in f["deployment_id"]["any_"]]
        bounds = f.get("end_time", {})
        parse = lambda t: datetime.fromisoformat(t)
        if "after_" in bounds:
            found = [r for r in found if r["end_time"] and parse(r["end_time"]) >= parse(bounds["after_"])]
        if "before_" in bounds:
            found = [r for r in found if r["end_time"] and parse(r["end_time"]) <= parse(bounds["before_"])]
        return found[offset:offset + limit]


def findings(func, runs, settings=None, **kwargs):
    items = list(func(SimpleNamespace(prefect=Prefect(runs, **kwargs)), settings or {}, CURSOR))
    return [i for i in items if isinstance(i, Finding)], [i for i in items if isinstance(i, Cursor)]


def test_the_window_is_judged_by_end_time():
    runs = [run("sync", start=START - timedelta(hours=1), end=START + timedelta(hours=1)),
            run("download__a", end=START - timedelta(seconds=1)),
            run("download__a", end=START), run("model-runner", end=NOW)]
    found, cursor = findings(flows.failed_runs, runs)
    assert [f.subject for f in found] == ["model-runner", "sync"]
    assert cursor == [Cursor({"watermark": NOW.isoformat()})]
    assert findings(downloads.failed_runs, runs)[0] == []


def test_one_line_per_deployment_with_later_success():
    runs = [run("download__a", end=NOW - timedelta(hours=h), name=str(h)) for h in (5, 4, 3)]
    runs.append(run("download__a", state="COMPLETED", end=NOW - timedelta(hours=1)))
    found, _ = findings(downloads.failed_runs, runs)
    assert len(found) == 1 and found[0].category == "downloads"
    assert "3 failed" in found[0].message and "succeeded since" in found[0].message
    assert "boom" in found[0].message


def test_info_deployments_and_downloads_are_split():
    runs = [run("model-runner", end=NOW), run("download__a", end=NOW)]
    found, _ = findings(flows.failed_runs, runs, {"info_deployments": ["model-runner"]})
    assert [(f.subject, f.severity) for f in found] == [("model-runner", "info")]
    assert "succeeded since" not in found[0].message


def test_all_pages_are_counted_and_a_failing_page_raises():
    runs = [run("sync", end=NOW, name=str(i)) for i in range(450)]
    found, _ = findings(flows.failed_runs, runs)
    assert "450 failed" in found[0].message
    with pytest.raises(requests.HTTPError):
        findings(flows.failed_runs, runs, fail_offset=200)


def test_stuck_runs():
    old, new = NOW - timedelta(hours=7), NOW - timedelta(hours=1)
    runs = [run("sync", "PENDING", since=old, name="pending"),
            run("sync", "RUNNING", since=old, name="running"),
            run("sync", "PENDING", since=new, name="fresh"),
            run("sync", "SCHEDULED", state_name="Late", due=old, name="late"),
            run("sync", "SCHEDULED", state_name="Late", due=new, name="slightly")]
    found, cursor = findings(flows.stuck_runs, runs)
    assert sorted(f.message.split()[1] for f in found) == ["late", "pending", "running"] and cursor == []
