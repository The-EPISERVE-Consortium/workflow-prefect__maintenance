"""A failed fetch, a slow unit list and a half-done step must not lose or hide anything."""
import time

import pytest

from maintenance.findings import ItemDone, Progress, UnitFailed, UnitStart
from maintenance.git import Git, GitError
from maintenance.items import PARTIAL, loop, saved
from maintenance.runner import ItemResult
from maintenance.steps import DISCOVERY, Budget, walk
from tests.test_steps import Walk, note, states, texts


def run(world, state, record=None, budget=None, settings=None, units=None, clone=None):
    """(lines, return value) of one walk."""
    world.clones += 1
    git = clone or Git.clone(world.repo.url, world.tmp / f"r{world.clones}", {}, 600)
    lines, done = [], walk("repo", git, {**(record or {}), "state": state}, settings or {}, "f",
                           units or world.units, world.work, lambda *a: iter(()),
                           budget or Budget(time.monotonic() + 600, None), note)
    while True:
        try:
            lines.append(next(done))
        except StopIteration as end:
            return lines, end.value


def broken(since, step, pin):
    raise GitError("git diff: timeout")


def test_only_the_servers_no_means_a_commit_is_gone(tmp_path):
    world = Walk(tmp_path)
    git = Git.clone(world.repo.url, tmp_path / "c", {}, 60)
    assert git.exists("1" * 40) is False
    git._run("remote", "set-url", "origin", f"file://{tmp_path}/offline")
    with pytest.raises(GitError):
        git.exists("1" * 40)


def test_a_failed_fetch_keeps_the_checkpoint(tmp_path):
    world = Walk(tmp_path)
    git = Git.clone(world.repo.url, tmp_path / "c", {}, 60)
    git._run("remote", "set-url", "origin", f"file://{tmp_path}/offline")
    lines = []
    with pytest.raises(GitError):
        for line in walk("repo", git, {"state": world.at("1" * 40)}, {}, "f", world.units, world.work,
                         lambda *a: iter(()), Budget(time.monotonic() + 60, None), note):
            lines.append(line)
    assert states(lines) == []


def test_a_unit_list_that_fails_counts_and_is_passed_the_third_time(tmp_path):
    world = Walk(tmp_path)
    step = world.shas[0]
    identity = world.identity(step, DISCOVERY)
    lines, ok = run(world, world.at(world.start), units=broken)
    assert ok is False and UnitFailed("repo", identity, "git diff: timeout") in lines
    assert states(lines) == [world.at(world.start, step)]
    lines, ok = run(world, world.at(world.start, step), {"failed_at": identity, "failures": 2}, units=broken)
    assert ok is True and states(lines)[-1] == world.at(step)
    assert texts(lines) == [f"repo: not checked: failed 3 times (commits of {step[:7]})"]


def test_a_run_killed_while_listing_units_is_counted_on_every_night(tmp_path):
    world = Walk(tmp_path)
    step = world.shas[0]
    record, identity = None, world.identity(step, DISCOVERY)
    for night in range(3):
        git = Git.clone(world.repo.url, tmp_path / f"k{night}", {}, 60)
        done = walk("repo", git, record or {"state": world.at(world.start)}, {}, "f", world.units, world.work,
                    lambda *a: iter(()), Budget(time.monotonic() + 60, None), note)
        result = ItemResult(started=True)
        for line in done:
            if isinstance(line, Progress):
                result.state = line.state
            if isinstance(line, UnitStart):
                result.failed_unit = line.unit  # killed here: the runner counts the open unit
                break
        assert result.failed_unit == identity
        record = saved(record or {**saved(None, "repo", None, 0, True, False), "state": world.at(world.start)},
                       "repo", result, night + 1, True, False)
        assert record["failures"] == night + 1
    lines, _ = run(world, record["state"], record)
    assert f"repo: not checked: failed 3 times (commits of {step[:7]})" in texts(lines)
    assert states(lines)[-1] == world.at(step)


def test_listing_units_has_the_time_of_one_unit(tmp_path):
    world = Walk(tmp_path)
    git = Git.clone(world.repo.url, tmp_path / "c", {}, 3600)
    before, seen = git.deadline, []

    def units(since, step, pin):
        seen.append(git.deadline - time.monotonic())
        return world.units(since, step, pin)

    run(world, world.at(world.start), settings={"item_timeout_seconds": 100}, units=units, clone=git)
    assert seen[0] <= 100 and git.deadline == before


def test_a_used_up_budget_or_a_commit_limit_is_only_partial(tmp_path):
    world = Walk(tmp_path, commits=3)
    assert run(world, world.at(world.start), budget=Budget(time.monotonic() + 60, 2))[1] == PARTIAL
    lines, value = run(world, world.at(world.start), settings={"max_steps": 2})
    assert value == PARTIAL and "repo: partly checked: more commits are waiting" in texts(lines)
    assert run(world, world.at(world.start))[1] is True


def test_a_partial_item_is_no_success():
    def check_item(name, record):
        yield Progress(name, {"position": 1})
        return PARTIAL

    lines = list(loop(["a"], {"items": {}}, time.monotonic() + 60, note, check_item))
    assert ItemDone("a", False, "partly checked") in lines
    result = ItemResult(started=True, done=True, ok=False, state={"position": 1})
    record = saved(None, "a", result, 100, True, False)
    assert record["success"] is None and record["state"] == {"position": 1}
