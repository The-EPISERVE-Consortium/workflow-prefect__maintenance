import json
import re
import time
from types import SimpleNamespace

import pytest

from checks import code
from maintenance import llm
from maintenance.cursors import item_mark
from maintenance.findings import Examined, Finding, ItemDone, Items, Progress, UnitFailed
from maintenance.github import Repository
from maintenance.steps import UnitError
from tests.gitrepo import Repo
from tests.test_checks_secrets import token
from tests.test_sanitize import real as needs_gitleaks

pytestmark = needs_gitleaks
ITEM = "repo:security"
SETTINGS = {"url": "http://m", "model": "zib/konrad-1x", "exclude": ["*.lock"],
            "reviews": {"security": {"question": "Is it safe?"}}}


class World:
    def __init__(self, tmp_path, monkeypatch, upstream=None):
        self.repo = Repo(tmp_path / "src", empty=bool(upstream))
        if upstream:
            self.repo.git("pull", "-q", upstream.url, "main")
        self.start = self.repo.head()
        self.calls, self.answers = [], {}
        monkeypatch.setenv("ZIB_API_KEY", "sk-key")
        monkeypatch.setattr(code, "repositories", lambda client, settings: [Repository(
            "repo", self.repo.url, upstream and upstream.url, upstream and "main")])
        monkeypatch.setattr(llm, "ask", self.ask)

    def ask(self, url, key, model, messages, timeout, max_tokens, effort=None):
        self.limits, self.effort = (timeout, max_tokens), effort
        text = messages[1]["content"]
        self.calls.append(text)
        for path, answer in self.answers.items():
            if f"<<<DIFF {path}\n" in text:
                if isinstance(answer, Exception):
                    raise answer
                return answer if isinstance(answer, str) else json.dumps({"findings": answer})
        return '{"findings": []}'

    def run(self, state=None, settings=SETTINGS):
        state = state or self.state(self.start)
        cursor = {"items": {item_mark(ITEM): {"item": ITEM, "state": state, "failed_at": None, "failures": 0}}}
        ctx = SimpleNamespace(github=None, deadline=time.monotonic() + 3600)
        return list(code.llm_review(ctx, settings, cursor))

    def state(self, checkpoint, step=None, position=0, fingerprint="", upstream=None):
        return {"checkpoint": checkpoint, "step": step, "upstream": upstream, "fingerprint": fingerprint,
                "position": position}

    def diffed(self):
        return [re.search(r"<<<DIFF (.+)\n", text)[1] for text in self.calls]


def states(items):
    return [i.state for i in items if isinstance(i, Progress)]


def messages(items, check="review_problems"):
    return [i.message for i in items if isinstance(i, Finding) and i.check == check]


def reviews(items, check="llm_review.security"):
    return [i for i in items if isinstance(i, Finding) and i.check == check]


def finding(reference, severity="high"):
    return {"reference": reference, "severity": severity, "reason": "open\ndoor"}


def test_one_call_per_file_in_path_order(tmp_path, monkeypatch):
    world = World(tmp_path, monkeypatch)
    step = world.repo.commit({"c.py": "3\n", "a.py": "1\n", "b.py": "2\n"})
    world.answers = {"b.py": [finding("L1"), finding("L9")]}
    items = world.run()
    assert world.diffed() == ["a.py", "b.py", "c.py"] and states(items)[-2]["position"] == 3
    assert states(items)[-1]["checkpoint"] == step
    (found,) = reviews(items)
    assert (found.severity, found.subject) == ("warning", f"repo@{step[:7]} b.py:new1")
    assert found.message == 'worth a look: model says "open door"'
    assert messages(items) == [f"1 findings dropped (line not in the change): repo@{step[:7]} b.py"]
    assert [i for i in items if isinstance(i, Items)] == [Items((ITEM,))]
    assert [i.ok for i in items if isinstance(i, ItemDone)] == [True]


def test_a_large_diff_continues_inside_the_file(tmp_path, monkeypatch):
    world = World(tmp_path, monkeypatch)
    lines = [f"line {n}\n" for n in range(40)]
    base = world.repo.commit({"a.py": "".join(lines)})
    lines[2], lines[30] = "changed\n", "changed too\n"
    world.repo.commit({"a.py": "".join(lines)})
    settings = dict(SETTINGS, max_chunk_chars=150)
    first = world.ask
    monkeypatch.setattr(llm, "ask", lambda *a: first(*a) if not world.calls else (_ for _ in ()).throw(UnitError("x")))
    items = world.run(world.state(base), settings)
    assert states(items)[-1]["position"] == 1 and any(isinstance(i, UnitFailed) for i in items)
    monkeypatch.setattr(llm, "ask", first)
    items = world.run(states(items)[-1], settings)
    assert len(world.calls) == 2 and "changed too" in world.calls[-1]


def test_deleted_files_are_reviewed_with_old_lines(tmp_path, monkeypatch):
    world = World(tmp_path, monkeypatch)
    base = world.repo.commit({"auth.py": "check_login()\n"})
    step = world.repo.commit({"auth.py": None})
    world.answers = {"auth.py": [finding("L1", "low")]}
    (found,) = reviews(world.run(world.state(base)))
    assert (found.severity, found.subject) == ("info", f"repo@{step[:7]} auth.py:old1")
    assert found.message == 'model says "open door"'


def test_context_is_read_at_the_step_and_can_be_cited(tmp_path, monkeypatch):
    world = World(tmp_path, monkeypatch)
    step = world.repo.commit({"a.py": "1\n", "README.md": "then\n"})
    world.repo.commit({"README.md": "now\n"})
    settings = dict(SETTINGS, max_steps=1, reviews={"documentation": {
        "question": "Docs?", "context": ["README.md", "CLAUDE.md"]}})
    world.answers = {"a.py": [finding("L2")]}
    cursor = {"items": {item_mark("repo:documentation"): {
        "item": "repo:documentation", "state": world.state(world.start), "failed_at": None, "failures": 0}}}
    ctx = SimpleNamespace(github=None, deadline=time.monotonic() + 300)
    items = list(code.llm_review(ctx, settings, cursor))
    assert all(re.search(r"<<<FILE README.md\n\[L[0-9]+\] then\n", call) for call in world.calls)
    (found,) = reviews(items, "llm_review.documentation")[:1]
    assert found.subject == f"repo@{step[:7]} README.md:1"
    assert f"context file missing: CLAUDE.md: repo@{step[:7]}" in messages(items)


def test_an_answer_that_does_not_parse_fails_the_unit(tmp_path, monkeypatch):
    world = World(tmp_path, monkeypatch)
    world.repo.commit({"a.py": "1\n"})
    world.answers = {"a.py": "looks fine"}
    items = world.run()
    assert any(isinstance(i, UnitFailed) for i in items)
    assert [i.ok for i in items if isinstance(i, ItemDone)] == [False]


def test_secrets_are_not_sent(tmp_path, monkeypatch):
    world = World(tmp_path, monkeypatch)
    secret = token()
    step = world.repo.commit({"a.py": f'key = "{secret}"\n', "b.py": "1\n", "README.md": f"token: {secret}\n"})
    settings = dict(SETTINGS, reviews={"security": {"question": "q", "context": ["README.md"]}})
    items = world.run(settings=settings)
    assert world.diffed() == ["b.py"] and not any(secret in call for call in world.calls)
    assert "<<<FILE" not in world.calls[0]
    notes = messages(items)
    assert f"not reviewed: possible secret in the change: repo@{step[:7]} a.py" in notes
    assert f"context file left out: possible secret: repo@{step[:7]} README.md" in notes


def test_what_is_not_reviewed_is_listed_with_the_step(tmp_path, monkeypatch):
    world = World(tmp_path, monkeypatch)
    step = world.repo.commit({"x.lock": "1\n", "big.py": "x" * 2000 + "\n", "hunk.py": "y" * 300 + "\n",
                              "data.bin": b"\x00\x01\x02", "ok.py": "1\n"})
    items = world.run(settings=dict(SETTINGS, max_file_bytes=1000, max_chunk_chars=200))
    assert world.diffed() == ["ok.py"]
    for reason, path in (("excluded path", "x.lock"), ("file too large", "big.py"),
                         ("hunk too large", "hunk.py"), ("binary file", "data.bin")):
        assert f"not reviewed: {reason}: repo@{step[:7]} {path}" in messages(items)
    listed = next(n for n, i in enumerate(items) if isinstance(i, Finding) and "binary file" in i.message)
    assert states(items[listed:])[-1]["checkpoint"] == step


def test_a_fork_reviews_its_own_commits_and_the_merges_own_lines(tmp_path, monkeypatch):
    upstream = Repo(tmp_path / "upstream")
    upstream.commit({"f": "one\ntwo\nthree\n"})
    world = World(tmp_path, monkeypatch, upstream)
    world.repo.commit({"f": "one\nours\nthree\n"})
    upstream.commit({"f": "one\ntheirs\nthree\n", "up.py": "upstream code\n"})
    world.repo.git("fetch", "-q", upstream.url, "main")
    world.repo.merge("FETCH_HEAD", {"f": "one\nresolved\nthree\n"})
    items = world.run()
    assert world.diffed() == ["f", "f"] and not any("upstream code" in call for call in world.calls)
    assert "++resolved" in world.calls[1]
    assert "not reviewed: upstream (1 commits)" in messages(items)


def test_a_changed_question_restarts_a_partly_done_step(tmp_path, monkeypatch):
    world = World(tmp_path, monkeypatch)
    step = world.repo.commit({"a.py": "1\n", "b.py": "2\n"})
    items = world.run(world.state(world.start, step, 1, "old"))
    assert world.diffed() == ["a.py", "b.py"]
    assert f"settings changed: {step[:7]} restarted" in messages(items)


def test_without_a_key_nothing_is_started(tmp_path, monkeypatch):
    world = World(tmp_path, monkeypatch)
    monkeypatch.delenv("ZIB_API_KEY")
    items = world.run()
    assert messages(items) == ["ZIB_API_KEY is not set in the flow run"] and len(items) == 1


def test_a_model_call_has_five_minutes_and_16000_tokens_unless_set_otherwise(tmp_path, monkeypatch):
    world = World(tmp_path, monkeypatch)
    world.repo.commit({"a.py": "1\n"})
    world.run()
    assert world.limits == (300, 16_000)
    world.run(settings={**SETTINGS, "model_timeout_seconds": 90, "max_tokens": 5000})
    assert world.limits == (90, 5000)


def test_the_reasoning_effort_setting_reaches_the_model_call(tmp_path, monkeypatch):
    world = World(tmp_path, monkeypatch)
    world.repo.commit({"a.py": "1\n"})
    world.run()
    assert world.effort is None
    world.run(settings={**SETTINGS, "reasoning_effort": "none"})
    assert world.effort == "none"


class Thinking:
    """A model that runs out of tokens while it thinks, unless thinking is off."""

    def __init__(self, world, monkeypatch, cut_off_always=False):
        self.efforts = []
        real = world.ask

        def ask(url, key, model, messages, timeout, max_tokens, effort=None):
            self.efforts.append(effort)
            if effort != "none" or cut_off_always:
                raise llm.CutOff("model answer cut off at the token limit")
            return real(url, key, model, messages, timeout, max_tokens, effort)

        monkeypatch.setattr(llm, "ask", ask)


def test_an_answer_cut_off_while_thinking_is_asked_again_without_thinking(tmp_path, monkeypatch):
    world = World(tmp_path, monkeypatch)
    world.repo.commit({"a.py": "1\n"})
    world.answers = {"a.py": [finding("L1")]}
    model = Thinking(world, monkeypatch)
    items = world.run()
    assert model.efforts == [None, "none"]
    (found,) = reviews(items)
    assert found.message.startswith('worth a look: reviewed without thinking: model says "open door"')
    assert found.details == [{"without_thinking": True}]
    (note,) = [i for i in items if isinstance(i, Finding) and i.check == "review_problems"]
    assert note.severity == "info" and note.subject == ITEM
    assert note.message.startswith("reviewed without thinking, the answer with thinking was cut off: repo@")
    assert note.message.endswith("a.py") and note.details == [{"without_thinking": True}]
    assert ItemDone(ITEM, True) in items and not [i for i in items if isinstance(i, UnitFailed)]


def test_a_review_without_thinking_that_finds_nothing_is_still_noted(tmp_path, monkeypatch):
    world = World(tmp_path, monkeypatch)
    world.repo.commit({"a.py": "1\n"})
    Thinking(world, monkeypatch)
    items = world.run()
    assert not reviews(items)
    assert [i.message[:34] for i in items if isinstance(i, Finding)] == ["reviewed without thinking, the ans"]


def test_a_unit_that_is_cut_off_without_thinking_too_fails_as_before(tmp_path, monkeypatch):
    world = World(tmp_path, monkeypatch)
    world.repo.commit({"a.py": "1\n"})
    model = Thinking(world, monkeypatch, cut_off_always=True)
    items = world.run()
    assert model.efforts == [None, "none"]
    assert [i for i in items if isinstance(i, UnitFailed)] and ItemDone(ITEM, False) in items


def test_no_second_try_when_thinking_is_off_already(tmp_path, monkeypatch):
    world = World(tmp_path, monkeypatch)
    world.repo.commit({"a.py": "1\n"})
    model = Thinking(world, monkeypatch, cut_off_always=True)
    world.run(settings={**SETTINGS, "reasoning_effort": "none"})
    assert model.efforts == ["none"]


def test_read_timeout_retries_once_and_counts_both_calls(tmp_path, monkeypatch):
    world = World(tmp_path, monkeypatch)
    world.repo.commit({"a.py": "1\n"})
    attempts = []

    def ask(*args):
        attempts.append(args[-1])
        if len(attempts) == 1:
            raise llm.ReadTimeout("model read timed out")
        return world.ask(*args)

    monkeypatch.setattr(llm, "ask", ask)
    items = world.run()
    assert attempts == [None, "none"]
    assert "timed out" in messages(items)[0]
    assert Examined("1 reviews, 2 model calls") in items
    assert ItemDone(ITEM, True) in items


def test_docstring_and_markdown_resume_independently(tmp_path, monkeypatch):
    world = World(tmp_path, monkeypatch)
    world.repo.commit({"a.py": 'def f():\n    """Return one."""\n    return 2\n', "README.md": "# f\nReturns one.\n"})
    settings = dict(SETTINGS, require_evidence=True, reviews={"security": {
        "question": "Markdown", "sections": True, "docstrings": "Function check", "context": ["README.md"]}})
    prompts = []

    def ask(url, key, model, messages, *args):
        prompts.append(messages[1]["content"])
        if len(prompts) == 1:  # README.md
            return '{"findings":[]}'
        if len(prompts) == 2:
            return json.dumps({"findings": [dict(finding("L2"), evidence="L3")]})
        if len(prompts) == 3:
            raise UnitError("failed")
        return '{"findings":[]}'

    monkeypatch.setattr(llm, "ask", ask)
    first = world.run(settings=settings)
    assert states(first)[-1]["position"] == 2
    assert "Function check" in prompts[1] and "<<<FILE README.md" not in prompts[1]
    assert reviews(first)[0].subject.endswith("a.py:new2")
    second = world.run(states(first)[-1], settings)
    assert prompts[2] == prompts[3] and prompts[3].startswith("Markdown")
    assert len(prompts) == 4 and ItemDone(ITEM, True) in second


def test_paused_documentation_is_not_scheduled_or_reported_missing(tmp_path, monkeypatch):
    from maintenance.nightly import _absent
    from maintenance.runner import CheckResult

    world = World(tmp_path, monkeypatch)
    world.repo.commit({"a.py": 'def f():\n    """Return one."""\n    return 2\n'})
    settings = dict(SETTINGS, reviews={**SETTINGS["reviews"], "documentation": {
        "enabled": False, "question": "Docs?", "docstrings": "Check function"}})
    items = world.run(settings=settings)
    assert Items((ITEM,)) in items and world.diffed() == ["a.py"]
    paused = "repo:documentation"
    records = {item_mark(paused): {"item": paused, "state": world.state(world.start)}}
    result = CheckResult("code.llm_review", item_names=[ITEM])
    assert _absent("code.llm_review", result, records, None, 1, {"documentation"}) == ({}, [], set())
