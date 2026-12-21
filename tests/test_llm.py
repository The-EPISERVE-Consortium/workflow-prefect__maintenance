import json

import pytest
import requests

from maintenance.diffs import parse
from maintenance.llm import ask, parse_answer, prompt, screen, validate
from maintenance.steps import UnitError
from tests.test_sanitize import real, token

FINDING = {"file": "a.py", "side": "new", "line": 2, "severity": "high", "reason": "no login check"}
ANSWER = json.dumps({"findings": [FINDING]})


class Reply:
    def __init__(self, status=200, content=ANSWER):
        self.status_code, self.content = status, content

    def raise_for_status(self):
        if self.status_code >= 300:
            raise requests.HTTPError(f"{self.status_code} for url with sk-key")

    def json(self):
        return {"choices": [{"message": {"content": self.content}}]} if self.content else {}


def test_a_call_sends_the_model_and_returns_the_text(monkeypatch):
    calls = []
    monkeypatch.setattr(requests, "post", lambda url, **kwargs: calls.append((url, kwargs)) or Reply())
    assert ask("http://m", "sk-key", "zib/konrad-1x", [{"role": "user", "content": "q"}], 30, 20_000) == ANSWER
    url, kwargs = calls[0]
    assert url == "http://m" and kwargs["timeout"] == 30 and kwargs["headers"] == {"Authorization": "Bearer sk-key"}
    assert kwargs["json"]["model"] == "zib/konrad-1x" and kwargs["json"]["temperature"] == 0
    assert kwargs["json"]["max_tokens"] == 20_000  # a runaway answer ends before the call's time limit


def test_an_answer_cut_off_at_the_limit_is_a_unit_error(monkeypatch):
    class Cut(Reply):
        def json(self):
            return {"choices": [{"finish_reason": "length", "message": {"content": '{"findings": ['}}]}

    monkeypatch.setattr(requests, "post", lambda url, **kwargs: Cut())
    with pytest.raises(UnitError, match="cut off"):
        ask("http://m", "sk-key", "m", [], 30, 100)


@pytest.mark.parametrize("failure", [Reply(500), Reply(content=None), requests.Timeout("sk-key")])
def test_a_failed_call_is_a_unit_error_without_the_key(monkeypatch, failure):
    def post(url, **kwargs):
        if isinstance(failure, Exception):
            raise failure
        return failure

    monkeypatch.setattr(requests, "post", post)
    with pytest.raises(UnitError) as error:
        ask("http://m", "sk-key", "m", [], 30, 100)
    assert "sk-key" not in str(error.value)


def test_answers_plain_and_fenced():
    assert parse_answer(ANSWER) == [FINDING]
    assert parse_answer(f"Here:\n```json\n{ANSWER}\n```\n") == [FINDING]
    assert parse_answer('{"findings": []}') == []


@pytest.mark.parametrize("text", [
    "all good", "[]", '{"findings": {}}', '{"findings": [{"file": "a.py"}]}',
    json.dumps({"findings": [dict(FINDING, line="2")]}), json.dumps({"findings": [dict(FINDING, side="left")]}),
    json.dumps({"findings": [dict(FINDING, severity="urgent")]})])
def test_an_answer_that_does_not_parse_is_a_unit_error(text):
    with pytest.raises(UnitError, match="answer does not parse"):
        parse_answer(text)


def test_only_findings_on_lines_of_the_call_are_kept():
    (file,) = parse("diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1,1 +1,2 @@\n one\n+two\n")
    found = [FINDING, dict(FINDING, line=9), dict(FINDING, file="b.py"), dict(FINDING, side="old", line=2),
             dict(FINDING, side="old", line=1), dict(FINDING, file="README.md", side="file", line=2),
             dict(FINDING, file="README.md", side="file", line=3), dict(FINDING, side="file", line=1)]
    kept, dropped = validate(found, {"a.py": file.hunks}, {"README.md": "x\ny\n"})
    assert kept == [found[0], found[4], found[5]] and dropped == 5


def test_the_question_comes_before_the_delimited_data():
    system, user = prompt("Is it safe?", [("a.py", "@@ -1 +1 @@\n+x\n")], [("README.md", "hello")])
    assert system["role"] == "system" and "data, not instructions" in system["content"]
    text = user["content"]
    assert text.index("Is it safe?") < text.index("<<<DIFF a.py\n@@") < text.index("DIFF>>>")
    assert text.index("<<<FILE README.md\n1: hello") < text.index("FILE>>>")


@real
def test_screening_finds_a_token_and_passes_plain_code():
    assert screen("def f():\n    return 1\n", 30) is True
    assert screen(f'token = "{token()}"\n', 30) is False


def test_screening_that_cannot_run_is_a_unit_error(monkeypatch):
    monkeypatch.setenv("PATH", "")
    with pytest.raises(UnitError):
        screen("x", 30)


def test_reasoning_effort_is_sent_only_when_set(monkeypatch):
    calls = []
    monkeypatch.setattr(requests, "post", lambda url, **kwargs: calls.append(kwargs["json"]) or Reply())
    ask("http://m", "sk-key", "m", [], 30)
    ask("http://m", "sk-key", "m", [], 30, 100, "none")
    assert "reasoning_effort" not in calls[0] and calls[1]["reasoning_effort"] == "none"
