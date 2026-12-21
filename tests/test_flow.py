from datetime import datetime, timedelta, timezone

import pytest

from maintenance.config import Config
from maintenance.cursors import CursorStore, StoreError
from maintenance.findings import Finding
from maintenance.nightly import Deps, nightly, send_test_mail
from maintenance.registry import REGISTRY, check
from maintenance.runner import CheckResult
from maintenance.sanitize import WITHHELD

TUESDAY = datetime(2026, 12, 22, 7, 0, tzinfo=timezone.utc)
A, B = "t.flows", "t.state"
MARK_A = "maintenance__watermark__t__flows"
NIGHTS_A = "maintenance__withheld__t__flows"


@pytest.fixture(autouse=True)
def checks_registered(monkeypatch):
    saved = dict(REGISTRY)
    REGISTRY.clear()
    check("t", "flows", needs=("window",))(lambda *a: [])
    check("t", "state")(lambda *a: [])
    yield
    REGISTRY.clear()
    REGISTRY.update(saved)


def finding(subject="s"):
    return Finding("t", "flows", "warning", subject, "m")


class World:
    def __init__(self, **results):
        self.data, self.mails, self.artifacts = {}, [], []
        self.results = {A: CheckResult(A, "ok", True, cursor={"watermark": TUESDAY.isoformat()}),
                        B: CheckResult(B, "ok", True)}
        self.withhold, self.smtp_fails, self.store_down, self.save_fails = False, False, False, False
        self.artifact_fails, self.seen_cursors = False, None

    def get(self, name):
        if self.store_down:
            raise StoreError("ConnectionError")
        return self.data.get(name)

    def set(self, name, value):
        if self.store_down or self.save_fails:
            raise StoreError("ConnectionError")
        self.data[name] = value

    def run(self, keys, config, spec, cursors):
        self.seen_cursors = cursors
        return {key: self.results[key] for key in keys}

    def findings(self, fs):
        if self.withhold and any(f.check == "flows" for f in fs):
            return [Finding(f.category, f.check, f.severity, "(withheld)", WITHHELD) for f in fs], True
        return list(fs), False

    def tested(self, items):
        return list(items)

    def send(self, message):
        if self.smtp_fails:
            raise OSError("smtp")
        self.mails.append(message)

    def artifact(self, text):
        if self.artifact_fails:
            raise OSError("artifact")
        self.artifacts.append(text)

    def nightly(self, now=TUESDAY):
        nightly(Config({}), Deps(CursorStore(self.get, self.set), self.run, self, self.send,
                                 self.artifact, {}, now))

    def text(self):
        return self.mails[-1].get_body().get_content()


def test_quiet_run_sends_nothing_advances_and_writes_the_artifact():
    w = World()
    w.nightly()
    assert w.mails == [] and w.data[MARK_A] == TUESDAY.isoformat()
    assert "no findings" in w.artifacts[0] and A in w.artifacts[0] and B in w.artifacts[0]


def test_monday_all_clear():
    w = World()
    w.nightly(TUESDAY - timedelta(days=1))
    assert "no findings" in w.mails[0]["Subject"]


def test_window_is_passed_to_windowed_checks_only():
    w = World()
    w.nightly()
    assert list(w.seen_cursors) == [A]
    assert w.seen_cursors[A]["window"]["end"] == TUESDAY.isoformat()


@pytest.mark.parametrize("result", [CheckResult(A, "error", False, error_type="ValueError"),
                                    CheckResult(A, "timeout", False),
                                    CheckResult(A, "ok", False, cursor={"watermark": "x"})])
def test_failed_or_incomplete_check_keeps_its_watermark(result):
    w = World()
    w.results[A] = result
    w.nightly()
    assert MARK_A not in w.data


def test_failed_check_is_reported():
    w = World()
    w.results[A] = CheckResult(A, "error", False, error_type="ValueError")
    w.results[B] = CheckResult(B, "timeout", False)
    w.nightly()
    assert "check failed: ValueError" in w.text() and "did not finish within 120 s" in w.text()


def test_unreachable_store_mails_a_warning_and_writes_nothing():
    w = World()
    w.store_down = True
    w.results[B] = CheckResult(B, "ok", True, [finding("other")])
    with pytest.raises(RuntimeError, match="cursor store"):
        w.nightly()
    assert "cursor store not reachable" in w.text() and "other" in w.text()
    assert w.seen_cursors[A]["window"]["start"] == (TUESDAY - timedelta(hours=24)).isoformat()


def test_quiet_run_with_unreachable_store_still_mails():
    w = World()
    w.store_down = True
    with pytest.raises(RuntimeError):
        w.nightly()
    assert "cursor store not reachable" in w.text()


def test_smtp_failure_fails_the_run_and_moves_no_cursor():
    w = World()
    w.smtp_fails = True
    w.results[A].findings = [finding()]
    with pytest.raises(RuntimeError, match="mail"):
        w.nightly()
    assert w.data == {} and w.artifacts


def test_withheld_finding_keeps_the_cursor_and_counts_nights():
    w = World()
    w.withhold = True
    w.results[A].findings = [finding()]
    w.nightly()
    w.nightly()
    assert MARK_A not in w.data and w.data[NIGHTS_A] == "2"
    assert "for 3 nights" not in w.text()
    w.nightly()
    assert "t.flows: output withheld for 3 nights" in w.text()
    w.withhold = False
    w.nightly()
    assert w.data[NIGHTS_A] == "0" and MARK_A in w.data


def test_failed_cursor_save_fails_the_run_after_the_mail():
    w = World()
    w.save_fails = True
    w.results[A].findings = [finding()]
    with pytest.raises(RuntimeError, match="cursor"):
        w.nightly()
    assert len(w.mails) == 1


def test_window_note_reaches_the_mail():
    w = World()
    w.data[MARK_A] = (TUESDAY - timedelta(days=10)).isoformat()
    w.nightly()
    assert "cut to 7 days" in w.text()


def test_artifact_failure_saves_cursors_and_fails_the_run():
    w = World()
    w.artifact_fails = True
    with pytest.raises(RuntimeError, match="artifact"):
        w.nightly()
    assert MARK_A in w.data


def test_test_mail_touches_no_cursor():
    w = World()
    send_test_mail(w.send, TUESDAY)
    assert "maintenance test" in w.mails[0]["Subject"] and w.data == {} and w.seen_cursors is None


def test_own_secrets_are_the_secretly_named_variables():
    from flow.maintenance_flow import own_secrets
    env = {"LAKEFS_SECRET_KEY": "abcdefgh", "HOME": "/root-home", "SHORT_TOKEN": "a"}
    assert own_secrets(env) == ["abcdefgh"]


def test_log_lines_reach_stdout_under_prefects_logging():
    import subprocess
    import sys
    from pathlib import Path
    code = ("from prefect.logging.configuration import setup_logging; setup_logging()\n"
            "import logging\nfrom flow.maintenance_flow import log_to_stdout\n"
            "log_to_stdout(); log_to_stdout(); logging.getLogger('maintenance').info('counted line')")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                         cwd=Path(__file__).resolve().parents[1]).stdout
    assert out.count("counted line") == 1


def test_a_store_that_recovers_after_a_failed_read_is_not_written():
    w = World()
    reads = []

    def get(name):
        reads.append(name)
        if len(reads) == 3:  # the first check's cursors are read, then the store fails once
            raise StoreError("ConnectionError")
        return w.data.get(name)

    w.get = get
    w.results[A].findings = [finding()]
    with pytest.raises(RuntimeError, match="cursor store"):
        w.nightly()
    assert w.data == {}


def test_reported_backups_are_passed_and_saved():
    check("t", "seen", needs=("seen",))(lambda *a: [])
    w = World()
    w.results["t.seen"] = CheckResult("t.seen", "ok", True, cursor={"seen": ["x"]})
    w.nightly()
    assert w.seen_cursors["t.seen"] == {"seen": None}
    w.nightly()
    assert w.seen_cursors["t.seen"] == {"seen": ["x"]}


def test_artifact_summarises_what_was_examined_and_found():
    w = World()
    w.results[A] = CheckResult(A, "ok", True, [finding("a"), finding("b")], examined="5 runs",
                               cursor={"watermark": TUESDAY.isoformat()})
    w.results[B] = CheckResult(B, "error", False, error_type="ValueError")
    w.nightly()
    text = w.artifacts[0]
    assert "| Check | Status | Examined | critical | warning | info |" in text
    assert f"| {A} | ok | 5 runs | 0 | 2 | 0 |" in text
    assert f"| {B} | error (incomplete) | - | 0 | 1 | 0 |" in text
