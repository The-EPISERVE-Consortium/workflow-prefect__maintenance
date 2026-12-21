import pytest

from maintenance import runner
from maintenance.config import Config
from maintenance.runner import CheckResult, run_checks
from tests.test_runner import run


@pytest.fixture(autouse=True)
def demo(monkeypatch):
    monkeypatch.setenv("MAINTENANCE_TEST_CHECKS", "1")


def unit(position):
    return {"checkpoint": "c", "step": "s", "upstream": None, "fingerprint": "f", "position": position}


def test_item_findings_and_last_progress_survive_a_kill():
    r = run(["demo.items"], limit=5)["demo.items"]
    assert r.status == "timeout" and r.item_names == ["a", "b"]
    a, b = r.items["a"], r.items["b"]
    assert [f.subject for f in a.findings] == ["u0", "u1", "u2"]
    assert a.state == {"position": 3} and a.started and a.done and a.ok and a.failed_unit is None
    assert b.started and not b.done and b.failed_unit == unit(0) and b.state is None
    assert [f.subject for f in r.findings] == ["after"]


def test_unit_failed_line_marks_the_failed_unit():
    item = run(["demo.unit_fails"])["demo.unit_fails"].items["x"]
    assert item.failed_unit == unit(0) and item.state is None and item.done and not item.ok
    assert item.reason == "boom"


def test_check_level_findings_have_no_item():
    r = run(["demo.one"])["demo.one"]
    assert r.items == {} and r.item_names is None and len(r.findings) == 1


def test_longest_checks_start_first(monkeypatch):
    calls = []
    monkeypatch.setattr(runner, "_run", lambda key, limit, request: calls.append(key) or CheckResult(key))
    config = Config({})
    config._settings = {"demo.one": {"timeout_seconds": 10}, "demo.hangs": {"timeout_seconds": 50}}
    results = run_checks(["demo.one", "demo.hangs"], config, {}, parallel=1)
    assert calls == ["demo.hangs", "demo.one"] and list(results) == ["demo.one", "demo.hangs"]


def test_deadline_reaches_the_check():
    r = run(["demo.deadline"], limit=100)["demo.deadline"]
    assert 35 < float(r.findings[0].subject) <= 40
