"""Walks a repository's new steps (first-parent commits), each as a fixed sequence of units.

The saved state of an item: checkpoint (last finished step), and inside a step the step, the pinned
upstream commit, the settings fingerprint and the position (index of the next unit).
"""
import time
from dataclasses import dataclass

from maintenance.findings import Progress, UnitFailed, UnitStart
from maintenance.git import GitError
from maintenance.items import PARTIAL

MAX_STEPS = 50
FAILED_NIGHTS = 3
ITEM_TIMEOUT = 300
DISCOVERY = -1  # the position of listing a step's units


class UnitError(Exception):
    pass


@dataclass(frozen=True)
class Unit:
    step: str
    position: int
    key: str  # how the report names it
    payload: object


@dataclass
class Budget:
    deadline: float  # time.monotonic()
    units_left: int | None

    def exhausted(self) -> bool:
        return time.monotonic() >= self.deadline or self.units_left == 0

    def use(self) -> None:
        if self.units_left is not None:
            self.units_left -= 1


def _state(checkpoint, fingerprint, step=None, upstream=None, position=0) -> dict:
    return {"checkpoint": checkpoint, "step": step, "upstream": upstream, "fingerprint": fingerprint,
            "position": position}


def walk(item, git, record, settings, fingerprint, units, work, at_step_end, budget, note,
         upstream=None, back=0):
    """Yields findings and protocol lines of one item. Returns False if a unit failed, PARTIAL if
    new commits are left for a later run, else True.

    Listing a step's units counts as a unit of its own, at position DISCOVERY.

    units(since, step, pin) -> [Unit]; work(unit) yields findings or raises UnitError;
    at_step_end(since, step, pin) yields what a finished step leaves to report.
    """
    record = record or {}
    state = record.get("state") or {}
    checkpoint, saved_step = state.get("checkpoint"), state.get("step")
    head = git.head()
    if head is None:
        return True  # an empty repository
    if not checkpoint:
        if not back:
            yield Progress(item, _state(head, fingerprint))
            return True
        last = git.first_parents(head, back + 1)
        checkpoint = last[-1]
    elif not git.exists(checkpoint) or (not git.is_ancestor(checkpoint, head) and not git.merge_base(checkpoint, head)):
        yield note("warning", item, f"checkpoint {checkpoint[:7]} no longer exists; restarted at the head")
        yield Progress(item, _state(head, fingerprint))
        return True
    elif not git.is_ancestor(checkpoint, head):
        yield note("info", item, "history rewritten: reviewing from the merge base")
        checkpoint, saved_step = git.merge_base(checkpoint, head), None
    most = settings.get("max_steps", MAX_STEPS)
    steps = git.steps(checkpoint, head, most + 1)
    more, steps = len(steps) > most, steps[:most]
    if steps and not git.on_first_parent(checkpoint, head):
        yield note("info", item, f"history changed: {steps[0][:7]} reviewed in full")

    failed_at, failures = record.get("failed_at"), record.get("failures") or 0
    for step in steps:
        since, pin, position, resumed = checkpoint, upstream, 0, False
        if step == saved_step:
            saved_pin = state.get("upstream")
            if state.get("fingerprint") != fingerprint:
                yield note("info", item, f"settings changed: {step[:7]} restarted")
            elif saved_pin and not git.exists(saved_pin):
                yield note("info", item, f"upstream history rewritten: {step[:7]} restarted")
            else:
                pin, position, resumed = saved_pin, state.get("position", 0), True
        if not resumed:  # saved before the first unit, so the pin and the fingerprint hold
            yield Progress(item, _state(since, fingerprint, step, pin))
        identity = _state(since, fingerprint, step, pin, DISCOVERY)
        sequence = None
        if not (failed_at == identity and failures >= FAILED_NIGHTS):
            if budget.exhausted():
                yield note("info", item, f"partly checked: {step[:7]} not started")
                return PARTIAL
            yield UnitStart(item, identity)
            deadline = git.deadline
            git.deadline = min(deadline, time.monotonic() + settings.get("item_timeout_seconds", ITEM_TIMEOUT))
            try:
                sequence = units(since, step, pin)
            except GitError as exc:
                if not (failed_at == identity and failures >= FAILED_NIGHTS - 1):
                    yield note("warning", item, f"unit failed ({exc}): commits of {step[:7]}")
                    yield UnitFailed(item, identity, str(exc))
                    return False
            finally:
                git.deadline = deadline
        if sequence is None:
            yield note("warning", item, f"not checked: failed {FAILED_NIGHTS} times (commits of {step[:7]})")
            yield Progress(item, _state(step, fingerprint))
            checkpoint = step
            continue
        yield Progress(item, _state(since, fingerprint, step, pin, position))
        for unit in sequence[position:]:
            if budget.exhausted():
                yield note("info", item, f"partly checked: {step[:7]} {unit.position} of {len(sequence)}")
                return PARTIAL
            identity = _state(since, fingerprint, step, pin, unit.position)
            yield UnitStart(item, identity)
            passed = note("warning", item, f"not checked: failed {FAILED_NIGHTS} times ({unit.key})")
            if failed_at == identity and failures >= FAILED_NIGHTS:
                yield passed
            else:
                try:
                    yield from work(unit)
                    budget.use()
                except UnitError as exc:
                    if failed_at == identity and failures >= FAILED_NIGHTS - 1:
                        yield passed
                    else:
                        yield note("warning", item, f"unit failed ({exc}): {unit.key}")
                        yield UnitFailed(item, identity, str(exc))
                        return False
            yield Progress(item, _state(since, fingerprint, step, pin, unit.position + 1))
        yield from at_step_end(since, step, pin)
        yield Progress(item, _state(step, fingerprint))
        checkpoint = step
    if more:
        yield note("info", item, "partly checked: more commits are waiting")
        return PARTIAL
    return True
