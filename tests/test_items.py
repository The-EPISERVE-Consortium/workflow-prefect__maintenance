import json

import pytest

from maintenance.config import Config
from maintenance.cursors import CursorStore, item_mark
from maintenance.findings import Finding
from maintenance.items import loop, order, saved, stale
from maintenance.nightly import Deps, nightly
from maintenance.registry import REGISTRY, check
from maintenance.runner import CheckResult, ItemResult
from maintenance.sanitize import WITHHELD
from tests.test_flow import TUESDAY, World

KEY = "t.repos"
NOW = int(TUESDAY.timestamp())
DAY = 86400


@pytest.fixture(autouse=True)
def item_check():
    saved_registry = dict(REGISTRY)
    REGISTRY.clear()
    check("t", "repos", needs=("items",))(lambda *a: [])
    yield
    REGISTRY.clear()
    REGISTRY.update(saved_registry)


def unit(position, step="s", checkpoint="c", fingerprint="f"):
    return {"checkpoint": checkpoint, "step": step, "upstream": None, "fingerprint": fingerprint,
            "position": position}


def state(position, step="s", checkpoint="c"):
    return {"checkpoint": checkpoint, "step": step, "upstream": None, "fingerprint": "f", "position": position}


def done(findings=(), at=None, ok=True, **kwargs):
    return ItemResult(started=True, done=True, ok=ok, findings=list(findings), state=at, **kwargs)


def killed(failed, at=None, findings=()):
    return ItemResult(started=True, findings=list(findings), state=at, failed_unit=failed)


def finding(subject):
    return Finding("t", "repos", "warning", subject, "m")


class Items(World):
    def __init__(self):
        super().__init__()
        self.results = {}
        self.set_items({})

    def set_items(self, items, names="same"):
        result = CheckResult(KEY, "ok", True, items=items)
        result.item_names = list(items) if names == "same" else names
        self.results[KEY] = result

    def findings(self, fs):
        if any(f.subject == "secret" for f in fs):
            return [Finding(f.category, f.check, f.severity, "(withheld)", WITHHELD) for f in fs], True
        return list(fs), False

    def nightly(self, now=TUESDAY):
        store = CursorStore(self.get, self.set,
                            lambda prefix: {k: v for k, v in self.data.items() if k.startswith(prefix)})
        nightly(Config({}), Deps(store, self.run, self, self.send, self.artifact, {}, now))

    def record(self, item):
        return json.loads(self.data[f"maintenance__item__t__repos__{item_mark(item)}"])

    def attempt(self):
        try:
            self.nightly()
        except RuntimeError:
            pass


def test_finished_item_advances_while_withheld_item_keeps_its_state():
    world = Items()
    world.set_items({"a": done(at=state(3)), "b": done([finding("secret")], at=state(3))})
    world.nightly()
    assert world.record("a")["state"] == state(3) and world.record("a")["success"] == NOW
    b = world.record("b")
    assert b["state"] is None and b["success"] is None and b["last"] == NOW and b["first"] == NOW


def test_kill_during_an_item_saves_its_last_attempt():
    world = Items()
    world.set_items({"b": killed(unit(0))})
    world.nightly()
    assert world.record("b")["last"] == NOW and world.record("b")["success"] is None
    assert world.seen_cursors[KEY] == {"items": {}}
    world.nightly()
    assert world.seen_cursors[KEY]["items"][item_mark("b")]["last"] == NOW


def test_three_unit_findings_are_reported_before_the_position_moves():
    world = Items()
    world.set_items({"a": done([finding("u0"), finding("u1"), finding("u2")], at=state(3))})
    world.smtp_fails = True
    world.attempt()
    assert world.record("a")["state"] is None and not world.mails
    world.smtp_fails = False
    world.nightly()
    assert all(f"u{n}" in world.text() for n in range(3))
    assert world.record("a")["state"] == state(3)


def test_failure_count_reaches_three_over_three_killed_nights():
    world = Items()
    for night, smtp_fails in enumerate((False, True, False), 1):
        world.smtp_fails = smtp_fails
        world.set_items({"a": killed(unit(0))})
        world.attempt()
        assert world.record("a")["failures"] == night
        assert world.record("a")["failed_at"] == unit(0)


def test_count_of_a_unit_beyond_unreported_progress_stays_with_that_unit():
    world = Items()
    world.set_items({"a": done(at=state(0))})
    world.nightly()
    world.smtp_fails = True
    world.set_items({"a": killed(unit(3), at=state(3), findings=[finding("u")])})
    world.attempt()
    record = world.record("a")
    assert (record["state"], record["failed_at"], record["failures"]) == (state(0), unit(3), 1)
    world.smtp_fails = False
    world.nightly()
    record = world.record("a")
    assert (record["state"], record["failed_at"], record["failures"]) == (state(3), unit(3), 2)
    # changed settings: the walk first saves the new fingerprint, then the unit is another one
    world.set_items({"a": killed(unit(3, fingerprint="other"), at=dict(state(3), fingerprint="other"))})
    world.nightly()
    assert world.record("a")["failures"] == 1


def test_first_attempt_at_a_new_step_keeps_its_count():
    world = Items()
    between = {"checkpoint": "c", "step": None, "upstream": None, "fingerprint": "f", "position": 0}
    world.set_items({"a": done(at=between)})
    world.nightly()
    world.smtp_fails = True
    for night in (1, 2):
        world.set_items({"a": killed(unit(0), at=state(0), findings=[finding("u")])})
        world.attempt()
        assert world.record("a")["state"] == between and world.record("a")["failures"] == night


def test_progress_past_the_failed_unit_resets_the_count():
    world = Items()
    world.set_items({"a": killed(unit(0), at=state(0))})
    world.nightly()
    assert world.record("a")["failures"] == 1
    world.set_items({"a": done(at=state(1))})
    world.nightly()
    record = world.record("a")
    assert (record["failed_at"], record["failures"]) == (None, 0)


def absent_line(world):
    return world.mails and "no longer listed" in world.text()


def test_item_absent_for_a_night_keeps_its_checkpoint_and_continues_when_back():
    world = Items()
    world.set_items({"a": done(at=state(2))})
    world.nightly()
    world.set_items({}, names=[])
    world.nightly()
    record = world.record("a")
    assert record["state"] == state(2) and record["absent_since"] == NOW and absent_line(world)
    world.mails.clear()
    world.nightly()
    assert not absent_line(world)
    world.set_items({"a": ItemResult()}, names=["a"])
    world.nightly()
    record = world.record("a")
    assert (record["absent_since"], record["absent_reported"], record["state"]) == (None, False, state(2))


def test_absence_finding_is_repeated_until_a_mail_carries_it():
    world = Items()
    world.set_items({"a": done(at=state(2))})
    world.nightly()
    world.set_items({}, names=[])
    world.smtp_fails = True
    world.attempt()
    assert world.record("a")["absent_reported"] is False
    world.smtp_fails = False
    world.nightly()
    assert absent_line(world) and world.record("a")["absent_reported"] is True


def test_withheld_absence_finding_stays_pending():
    world = Items()
    world.set_items({"secret": done(at=state(2))})
    world.nightly()
    world.set_items({}, names=[])
    world.nightly()
    assert world.mails and world.record("secret")["absent_reported"] is False


def test_unknown_listing_marks_nothing_absent():
    world = Items()
    world.set_items({"a": done(at=state(2))})
    world.nightly()
    world.set_items({}, names=None)
    world.nightly()
    assert world.record("a")["absent_since"] is None


def test_nothing_is_written_after_a_failed_read():
    world = Items()
    world.store_down = True
    world.set_items({"a": done(at=state(2))})
    world.attempt()
    assert world.data == {}


def test_a_record_that_cannot_be_saved_fails_the_run():
    world = Items()
    world.save_fails = True
    world.set_items({"a": done(at=state(2))})
    with pytest.raises(RuntimeError, match="items of t.repos not saved"):
        world.nightly()


def records(**times):
    return {item_mark(name): {"item": name, "first": first, "last": last, "success": success}
            for name, (first, last, success) in times.items()}


def test_order_puts_never_attempted_first_then_oldest_attempt():
    known = records(a=(1, 30, None), b=(1, 10, 10))
    assert order(["a", "b", "c", "d"], known) == ["c", "d", "b", "a"]


def test_stale_counts_from_first_attempt_when_never_successful():
    known = records(old=(NOW - 30 * DAY, NOW, NOW - 8 * DAY), never=(NOW - 9 * DAY, NOW, None),
                    fresh=(NOW - 30 * DAY, NOW, NOW - DAY), new=(NOW - DAY, NOW, None))
    assert stale(["old", "never", "fresh", "new", "unknown"], known, NOW) == [("old", 8), ("never", 9)]


def test_saved_without_a_result_changes_nothing():
    record = saved(None, "a", done(at=state(1)), NOW, True, False)
    assert saved(record, "a", None, NOW + DAY, True, False) == record


def test_an_absent_item_without_a_checkpoint_is_not_reported():
    world = Items()
    world.set_items({"image": done()})
    world.nightly()
    world.set_items({}, names=[])
    world.nightly()
    assert not absent_line(world) and world.record("image")["absent_since"] is None


def test_only_matches_the_item_or_its_repository():
    lines = list(loop(["a:security", "b:security", "c"], {"only": ["a", "c"]}, float("inf"), None,
                      lambda name, record: iter(())))
    assert lines[0].names == ("a:security", "c")
