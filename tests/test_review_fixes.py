"""Failure paths found in the final review."""
import json
import time
from types import SimpleNamespace

from checks import code
from maintenance.cursors import item_mark
from maintenance.findings import Examined, Finding, ItemDone, Items, Tested
from maintenance.github import Repository
from maintenance.runner import CheckResult, ItemResult
from tests.test_checks_dependencies import A, B, World as Images, pod
from tests.test_checks_llm_review import SETTINGS, World as Reviews, finding, reviews
from tests.test_checks_secrets import World as Secrets
from tests.test_items import KEY, Items as Nights, item_check  # noqa: F401  registers t.repos
from tests.test_sanitize import real as needs_gitleaks


def clock(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    return now


def test_a_clone_that_fails_is_reported_for_every_review_of_the_repository(tmp_path, monkeypatch):
    monkeypatch.setenv("ZIB_API_KEY", "k")
    monkeypatch.setattr(code, "repositories", lambda client, settings: [Repository(
        "gone", f"file://{tmp_path}/gone", None, None)])
    settings = dict(SETTINGS, reviews={"a": {"question": "q"}, "b": {"question": "q"}})
    ctx = SimpleNamespace(github=None, deadline=time.monotonic() + 600)
    items = list(code.llm_review(ctx, settings, {"items": {}}))
    assert [(i.item, i.ok, i.reason) for i in items if isinstance(i, ItemDone)] == [
        ("gone:a", False, "git clone failed (128)"), ("gone:b", False, "git clone failed (128)")]


@needs_gitleaks
def test_no_model_call_is_started_that_cannot_finish_in_time(tmp_path, monkeypatch):
    world = Reviews(tmp_path, monkeypatch)
    world.repo.commit({"a.py": "1\n", "b.py": "2\n", "c.py": "3\n"})
    now = clock(monkeypatch)
    real = world.ask

    def slow(*args):
        now[0] += 400
        return real(*args)

    monkeypatch.setattr(code.llm, "ask", slow)
    cursor = {"items": {}, "back": 1}
    ctx = SimpleNamespace(github=None, deadline=now[0] + 1000)
    list(code.llm_review(ctx, SETTINGS, cursor))
    assert world.diffed() == ["a.py", "b.py"]


def test_no_image_scan_is_started_that_cannot_finish_in_time(tmp_path, monkeypatch):
    world = Images(tmp_path, monkeypatch, [pod("p", A, B)])
    now = clock(monkeypatch)
    real = code.subprocess.run

    def slow(command, **kwargs):
        done = real(command, **kwargs)
        if command[1] == "image" and "--download-db-only" not in command:
            now[0] += 600
        return done

    monkeypatch.setattr(code.subprocess, "run", slow)
    ctx = SimpleNamespace(deadline=now[0] + 1000, k8s=SimpleNamespace(list=lambda path: world.pods))
    items = list(code.dependencies(ctx, world.settings, {"items": {}}))
    assert [i.item for i in items if isinstance(i, ItemDone)] == [A]
    assert any(f"not checked in this run: {B}" == i.message for i in items if isinstance(i, Finding))


@needs_gitleaks
def test_no_commit_scan_is_started_late_and_git_keeps_the_item_limit(tmp_path, monkeypatch):
    world = Secrets(tmp_path, monkeypatch)
    for name in "abc":
        world.repo.commit({name: "1\n"})
    now = clock(monkeypatch)
    scanned, bounds = [], []

    def scan(git, sha, timeout):
        scanned.append(sha)
        bounds.append(git.deadline - now[0])
        now[0] += 300
        return []

    monkeypatch.setattr(code, "_scan", scan)
    ctx = SimpleNamespace(github=None, deadline=now[0] + 1000)
    state = {"checkpoint": world.start, "step": None, "upstream": None, "fingerprint": "", "position": 0}
    cursor = {"items": {item_mark("repo"): {"item": "repo", "state": state, "failed_at": None, "failures": 0}}}
    list(code.secrets_check(ctx, {"item_timeout_seconds": 10_000}, cursor))
    assert len(scanned) == 2
    list(code.secrets_check(SimpleNamespace(github=None, deadline=now[0] + 5000), {"item_timeout_seconds": 100},
                            cursor))
    assert bounds[-1] <= 200


def test_items_not_reached_are_listed_after_a_kill():
    world = Nights()
    result = CheckResult(KEY, "timeout", False, items={"a": ItemResult(started=True, done=True, ok=True),
                                                       "b": ItemResult(started=True)})
    result.item_names = ["a", "b", "c", "d"]
    world.results[KEY] = result
    world.nightly()
    assert "not checked in this run: c, d" in world.text()


@needs_gitleaks
def test_model_text_is_never_a_link(tmp_path, monkeypatch):
    world = Reviews(tmp_path, monkeypatch)
    world.repo.commit({"a.py": "1\n"})
    reason = "see https://evil.example/x and www.evil.example, or FTP://host"
    world.answers = {"a.py": [dict(finding("a.py", 1), reason=reason)]}
    (found,) = reviews(world.run())
    assert "://" not in found.message and "www." not in found.message
    assert "evil" in found.message


def test_the_public_report_holds_no_code_findings():
    """The artifact can be read without a login: for code checks only counts, the detail goes by mail."""
    from maintenance.registry import check
    check("code", "secrets", needs=("items",))(lambda *a: [])
    world = Nights()
    found = Finding("code", "secrets", "critical", "playbooks@abc1234 keys.py:3", "possible secret (x)")
    item = ItemResult(started=True, done=True, ok=True, findings=[found],
                      tested=[Tested("docker.io/x@sha256:123", "critical", "2 critical"),
                              Tested("clean-repo", "ok", "3 commits scanned")])
    result = CheckResult("code.secrets", "ok", True, items={"playbooks": item})
    result.item_names = ["playbooks"]
    world.results["code.secrets"] = result
    world.results[KEY] = CheckResult(KEY, "ok", True, findings=[Finding("t", "repos", "warning", "shown", "m")])
    world.nightly()
    (report,) = world.artifacts
    assert "keys.py" not in report and "possible secret" not in report and "2 critical" not in report
    assert "| docker.io/x@sha256:123 | see mail |" in report
    assert "| clean-repo | ok | 3 commits scanned |" in report
    assert "| code.secrets | ok | - | 1 | 0 | 0 |" in report and "shown" in report
    assert "findings of the code checks are only in the mail" in report
    assert "playbooks@abc1234 keys.py:3 possible secret (x)" in world.text()


def listed(items):
    return [(t.subject, t.result, t.detail) for t in items if isinstance(t, Tested)]


def examined(items):
    return [e.what for e in items if isinstance(e, Examined)]


@needs_gitleaks
def test_every_repository_looked_at_is_listed_with_what_was_done(tmp_path, monkeypatch):
    world = Secrets(tmp_path, monkeypatch)
    world.repo.commit({"a": "1\n"})
    items = world.run()
    assert listed(items) == [("repo", "ok", "1 commits scanned")]
    assert examined(items) == ["1 repositories, 1 commits scanned"]
    first = list(code.secrets_check(SimpleNamespace(github=None, deadline=time.monotonic() + 120), {}, {"items": {}}))
    assert listed(first) == [("repo", "ok", "first run: checkpoint set")]


@needs_gitleaks
def test_a_review_with_a_finding_is_not_listed_as_ok(tmp_path, monkeypatch):
    world = Reviews(tmp_path, monkeypatch)
    world.repo.commit({"a.py": "1\n"})
    world.answers = {"a.py": [finding("a.py", 1)]}
    items = world.run()
    assert listed(items) == [("repo:security", "warning", "1 model calls")]
    assert examined(items) == ["1 reviews, 1 model calls"]


def test_a_repository_that_cannot_be_cloned_is_listed_as_not_checked(tmp_path, monkeypatch):
    monkeypatch.setattr(code, "repositories", lambda client, settings: [Repository(
        "gone", f"file://{tmp_path}/gone", None, None)])
    ctx = SimpleNamespace(github=None, deadline=time.monotonic() + 600)
    assert listed(code.secrets_check(ctx, {}, {"items": {}})) == [("gone", "warning", "not checked")]


def test_images_looked_at_are_counted(tmp_path, monkeypatch):
    world = Images(tmp_path, monkeypatch, [pod("p", A, B)])
    assert examined(world.run()) == ["2 images"]


def test_the_image_scan_has_an_hour_and_ten_minutes_per_image():
    from maintenance.config import Config
    config = Config({})
    assert (config.timeout("code.dependencies"), config.item_timeout("code.dependencies")) == (3600, 600)
