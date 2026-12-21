import time

import pytest

from maintenance.findings import Finding, Progress, UnitFailed, UnitStart
from maintenance.git import Git
from maintenance.steps import Budget, Unit, UnitError, walk
from tests.gitrepo import Repo


def note(severity, subject, message):
    return Finding("code", "secrets", severity, subject, message)


class Walk:
    """Three units per step, keyed <step7>-<n>; each yields one finding."""

    def __init__(self, tmp_path, commits=1):
        self.repo = Repo(tmp_path / "src")
        self.start = self.repo.head()
        self.shas = [self.repo.commit({f"f{n}": "x\n"}) for n in range(commits)]
        self.tmp, self.clones, self.fail = tmp_path, 0, set()

    def units(self, since, step, pin):
        return [Unit(step, n, f"{step[:7]}-{n}", None) for n in range(3)]

    def work(self, unit):
        if unit.key in self.fail:
            raise UnitError("boom")
        yield note("info", unit.key, "found")

    def run(self, state, failed_at=None, failures=0, fingerprint="f", budget=None, **kwargs):
        self.clones += 1
        git = Git.clone(self.repo.url, self.tmp / f"clone{self.clones}", {}, 60)
        record = None if state is None else {"state": state, "failed_at": failed_at, "failures": failures}
        return list(walk("repo", git, record, {}, fingerprint, self.units, self.work, lambda *a: iter(()),
                         budget or Budget(time.monotonic() + 60, None), note, **kwargs))

    def at(self, checkpoint, step=None, position=0, fingerprint="f"):
        return {"checkpoint": checkpoint, "step": step, "upstream": None, "fingerprint": fingerprint,
                "position": position}

    def identity(self, step, position, checkpoint=None, upstream=None, fingerprint="f"):
        return {"checkpoint": checkpoint or self.start, "step": step, "upstream": upstream,
                "fingerprint": fingerprint, "position": position}


def states(items):
    return [i.state for i in items if isinstance(i, Progress)]


def texts(items):
    return [f"{i.subject}: {i.message}" for i in items if isinstance(i, Finding) and i.message != "found"]


def found(items):
    return [i.subject for i in items if isinstance(i, Finding) and i.message == "found"]


def test_first_run_saves_the_head_and_reviews_nothing(tmp_path):
    world = Walk(tmp_path)
    items = world.run(None)
    assert states(items) == [world.at(world.shas[-1])] and len(items) == 1


def test_units_are_announced_done_and_saved_one_by_one(tmp_path):
    world = Walk(tmp_path)
    step = world.shas[0]
    items = world.run(world.at(world.start))
    listing = ["Progress", "UnitStart", "Progress"]  # the step, then the list of its units
    assert [type(i).__name__ for i in items] == listing + ["UnitStart", "Finding", "Progress"] * 3 + ["Progress"]
    assert items[1] == UnitStart("repo", world.identity(step, -1)) and items[3] == UnitStart(
        "repo", world.identity(step, 0))
    assert [s["position"] for s in states(items)] == [0, 0, 1, 2, 3, 0]
    assert states(items)[-1] == world.at(step)


def test_a_used_up_budget_leaves_the_step_partly_done_and_the_next_run_continues(tmp_path):
    world = Walk(tmp_path)
    step = world.shas[0]
    items = world.run(world.at(world.start), budget=Budget(time.monotonic() + 60, 2))
    assert states(items)[-1] == world.at(world.start, step, 2)
    assert texts(items) == [f"repo: partly checked: {step[:7]} 2 of 3"]
    assert found(world.run(states(items)[-1])) == [f"{step[:7]}-2"]


def test_a_unit_that_failed_three_times_is_passed(tmp_path):
    world = Walk(tmp_path)
    step = world.shas[0]
    items = world.run(world.at(world.start), failed_at=world.identity(step, 0), failures=3)
    assert texts(items) == [f"repo: not checked: failed 3 times ({step[:7]}-0)"]
    assert found(items) == [f"{step[:7]}-1", f"{step[:7]}-2"] and states(items)[-1] == world.at(step)


@pytest.mark.parametrize("other", [{"checkpoint": "x" * 40}, {"upstream": "y" * 40}, {"fingerprint": "g"}])
def test_a_count_of_another_unit_passes_nothing(tmp_path, other):
    world = Walk(tmp_path)
    step = world.shas[0]
    items = world.run(world.at(world.start), failed_at=world.identity(step, 0, **other), failures=3)
    assert len(found(items)) == 3


def test_a_failing_unit_stops_the_item_and_the_third_failure_passes_it(tmp_path):
    world = Walk(tmp_path)
    step = world.shas[0]
    world.fail = {f"{step[:7]}-1"}
    items = world.run(world.at(world.start))
    assert items[-1] == UnitFailed("repo", world.identity(step, 1), "boom")
    assert f"repo: unit failed (boom): {step[:7]}-1" in texts(items)
    items = world.run(world.at(world.start, step, 1), failed_at=world.identity(step, 1), failures=2)
    assert texts(items) == [f"repo: not checked: failed 3 times ({step[:7]}-1)"]
    assert states(items)[-1] == world.at(step)


def test_changed_settings_restart_a_partly_done_step(tmp_path):
    world = Walk(tmp_path)
    step = world.shas[0]
    items = world.run(world.at(world.start, step, 2), fingerprint="new")
    assert texts(items) == [f"repo: settings changed: {step[:7]} restarted"] and len(found(items)) == 3
    assert states(items)[0] == world.at(world.start, step, 0, "new")


def test_a_missing_checkpoint_restarts_at_the_head(tmp_path):
    world = Walk(tmp_path)
    items = world.run(world.at("1" * 40))
    assert texts(items) == ["repo: checkpoint 1111111 no longer exists; restarted at the head"]
    assert states(items) == [world.at(world.shas[-1])] and not found(items)


def test_a_rewritten_history_is_reviewed_from_the_merge_base(tmp_path):
    world = Walk(tmp_path)
    old = world.shas[0]
    world.repo.git("reset", "-q", "--hard", world.start)
    new = world.repo.commit({"g": "new\n"})
    items = world.run(world.at(old, "s", 2))
    assert texts(items) == ["repo: history rewritten: reviewing from the merge base"]
    assert len(found(items)) == 3 and states(items)[-1] == world.at(new)


def test_a_checkpoint_off_the_first_parent_line_reviews_the_merge_in_full(tmp_path):
    world = Walk(tmp_path)
    world.repo.checkout("side", new=True)
    side = world.repo.commit({"s": "1\n"})
    world.repo.checkout("main")
    world.repo.commit({"m": "1\n"})
    merged = world.repo.merge("side")
    items = world.run(world.at(side))
    assert f"repo: history changed: {world.repo.git('rev-list', '--first-parent', '--reverse', side + '..HEAD').split()[0][:7]} reviewed in full" in texts(items)
    assert states(items)[-1] == world.at(merged)


def test_at_most_50_steps_per_run(tmp_path):
    world = Walk(tmp_path, commits=60)
    items = world.run(world.at(world.start))
    assert states(items)[-1] == world.at(world.shas[49])


def test_back_reviews_the_last_steps_on_a_first_run(tmp_path):
    world = Walk(tmp_path, commits=3)
    items = world.run(None, back=2)
    assert len(found(items)) == 6 and states(items)[-1] == world.at(world.shas[-1])
