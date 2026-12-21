"""Every item a check looked at, for the detailed list of the report."""
import pytest

from checks import downloads, flows, health
from checks.datasets import stale
from checks.schema import missing_descriptions
from maintenance.config import Config
from maintenance.findings import Tested
from maintenance.runner import CheckResult, run_checks
from maintenance.sanitize import Sanitizer
from tests.test_checks_catalog import SETTINGS, ctx, package, record
from tests.test_checks_health import NOW, backup, certificate, k8s, schedule
from tests.test_checks_prefect import CURSOR, Prefect, run
from tests.test_flow import TUESDAY, World, checks_registered, finding  # noqa: F401
from tests.test_sanitize import real


def rows(items):
    return {i.subject: (i.result, i.detail) for i in items if isinstance(i, Tested)}


def test_every_data_file_is_listed():
    packages = [package(a=None, b=[{"name": "x", "description": "d"}], c=None)]
    found = rows(missing_descriptions(ctx(packages), {"ignore": ["c.parquet"]}, None))
    assert found == {"q1/a.parquet": ("warning", "no column descriptions"),
                     "q1/b.parquet": ("ok", "1 columns"),
                     "q1/c.parquet": ("skipped", "ignored in config.yaml")}


def test_every_dataset_is_listed():
    packages = [package(q) for q in ("new", "old", "s1")]
    found = rows(stale(ctx(packages, {"new": record(0), "old": record(9)}), SETTINGS, None))
    assert [found[q][0] for q in ("new", "old", "s1")] == ["ok", "warning", "skipped"]
    assert "limit 2 days" in found["old"][1]


def test_every_deployment_in_scope_is_listed():
    from types import SimpleNamespace
    c = SimpleNamespace(prefect=Prefect([run("model-runner", end=NOW)]))
    settings = {"info_deployments": ["model-runner"]}
    found = rows(flows.failed_runs(c, settings, CURSOR))
    assert {name: r for name, (r, _) in found.items()} == {"model-runner": "info", "sync": "ok"}
    assert list(rows(downloads.failed_runs(c, {}, CURSOR))) == ["download__a"]


def test_every_schedule_certificate_and_host_is_listed(monkeypatch):
    monkeypatch.setattr(health, "tls_expiry", lambda host, port, timeout: NOW.replace(year=NOW.year + 1))
    c = k8s(schedules=[schedule("d")], backups=[backup("b", "d")])
    assert rows(health.backups(c, {"schedules": ["d", "gone"]}, None))["d"][0] == "ok"
    assert rows(health.backups(c, {"schedules": ["d", "gone"]}, None))["gone"][0] == "warning"
    c = k8s(certificates=[certificate("a", 80), certificate("b", 2)])
    found = rows(health.certificates(c, {"hosts": ["h:443"]}, None))
    assert [found[s][0] for s in ("ns/a", "ns/b", "h:443")] == ["ok", "warning", "ok"]


def test_the_items_cross_the_process_boundary(monkeypatch):
    monkeypatch.setenv("MAINTENANCE_TEST_CHECKS", "1")
    result = run_checks(["demo.listed"], Config({}), {})["demo.listed"]
    assert result.tested == [Tested("item", "ok", "detail")]


@real
def test_listed_items_are_sanitized():
    cleaned = Sanitizer(["hunter2x"]).tested([Tested("a hunter2x", "ok", "b hunter2x")])
    assert cleaned == [Tested("a ***", "ok", "b ***")]


def test_the_report_lists_the_items_by_category_problems_first():
    w = World()
    w.results["t.flows"] = CheckResult("t.flows", "ok", True, [finding("bad")],
                                       cursor={"watermark": TUESDAY.isoformat()},
                                       tested=[Tested("fine", "ok", "a|b\nc"), Tested("bad", "warning", "late")])
    w.nightly()
    text = w.artifacts[0]
    assert "## Tested" in text and "### t\n" in text and "#### t.flows (2)" in text
    assert text.index("| bad | warning | late |") < text.index("| fine | ok | a/b c |")
    assert "#### t.state (0)" in text and "nothing to test" in text
