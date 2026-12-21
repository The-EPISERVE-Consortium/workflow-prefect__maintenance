import time
from pathlib import Path

import pytest

from maintenance.config import Config
from maintenance.runner import run_checks


@pytest.fixture(autouse=True)
def demo(monkeypatch):
    monkeypatch.setenv("MAINTENANCE_TEST_CHECKS", "1")


def run(keys, limit=60, **kwargs):
    config = Config({})
    config._settings = {k: {"timeout_seconds": limit} for k in keys}
    return run_checks(keys, config, {}, **kwargs)


def is_dead(pid):
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] == "Z"
    except FileNotFoundError:
        return True


def test_findings_and_cursor_come_back():
    r = run(["demo.one"], cursors={"demo.one": {"a": 1}})["demo.one"]
    assert (r.status, r.complete, r.cursor) == ("ok", True, {"watermark": "w"})
    assert [f.message for f in r.findings] == ["cursor={'a': 1}"]
    assert "printed by a check" in r.output


def test_raising_check_is_error_with_type_only():
    r = run(["demo.raises"])["demo.raises"]
    assert (r.status, r.error_type, r.complete) == ("error", "ValueError", False)
    assert "secret-ish" in r.output and r.findings == []


def test_hanging_check_and_its_child_are_killed():
    r = run(["demo.hangs"], limit=3)["demo.hangs"]
    assert (r.status, r.complete) == ("timeout", False)
    pids = [int(p) for p in r.findings[0].message.split()]
    deadline = time.time() + 15
    while not all(map(is_dead, pids)) and time.time() < deadline:
        time.sleep(0.2)
    assert all(map(is_dead, pids))


def test_other_checks_finish_while_one_hangs():
    results = run(["demo.hangs", "demo.one"], limit=3)
    assert results["demo.one"].status == "ok"


def test_large_output_on_both_pipes_does_not_block():
    r = run(["demo.loud"], limit=30)["demo.loud"]
    assert r.status == "ok" and len(r.findings) == 2000
    assert len(r.output) <= 256 * 1024


def test_stdout_over_the_cap_is_an_error():
    r = run(["demo.flood"], limit=60)["demo.flood"]
    assert (r.status, r.error_type) == ("error", "OutputTooLarge")


def test_incomplete_marker_sets_complete_false():
    r = run(["demo.partial"])["demo.partial"]
    assert (r.status, r.complete) == ("ok", False)


def test_at_most_parallel_checks_run_at_once():
    results = run([f"demo.timed{i}" for i in range(6)], parallel=4)
    spans = [tuple(map(float, r.findings[0].message.split())) for r in results.values()]
    assert max(sum(a <= start < b for a, b in spans) for start, _ in spans) <= 4


def test_unreachable_source_is_a_finding():
    r = run(["demo.unreach"])["demo.unreach"]
    assert (r.status, r.complete) == ("ok", False)
    assert [(f.subject, f.message) for f in r.findings] == [("Prefect", "Prefect not reachable")]


def test_item_limit_and_examined_pass_between_the_processes():
    config = Config({"demo": {"timeout": {"item_timeout_seconds": 7}}})
    r = run_checks(["demo.timeout"], config, {"doip": "http://d"})["demo.timeout"]
    assert [f.message for f in r.findings] == ["7"] and r.examined == "1 thing"
