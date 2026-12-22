import json
import time
from types import SimpleNamespace

import pytest
import requests

from checks import code
from maintenance import benchmark, llm, review, streaming
from maintenance.diffs import parse, fingerprint
from maintenance.steps import UnitError


class Response:
    headers = {"Content-Type": "text/event-stream"}
    closed = False

    def __init__(self, packets):
        self.packets = packets

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.closed = True

    def raise_for_status(self):
        pass

    def iter_lines(self, chunk_size):
        yield b": heartbeat"
        for packet in self.packets:
            yield b"data: " + json.dumps(packet).encode()
        yield b"data: [DONE]"


def delta(content="", reasoning="", finish=None):
    return {"choices": [{"delta": {"content": content, "reasoning_content": reasoning}, "finish_reason": finish}]}


def test_stream_joins_chunks_and_only_logs_counts(monkeypatch, capsys):
    reply = Response([delta(reasoning="private"), delta('{"find'), delta('ings":[]}', finish="stop"),
                      {"choices": [], "usage": {"completion_tokens": 44}}])
    sent = []
    monkeypatch.setattr(requests, "post", lambda *a, **kw: sent.append(kw) or reply)
    assert llm.ask("url", "secret", "model", [], 10, stream=True, temperature=0.6) == '{"findings":[]}'
    assert reply.closed and sent[0]["stream"] and sent[0]["json"]["temperature"] == 0.6
    log = capsys.readouterr().err
    assert "private" not in log and "secret" not in log
    assert json.loads(log)["completion_tokens"] == 44


@pytest.mark.parametrize("packets,error", [
    ([delta(reasoning="a " * 600)], streaming.Repetition),
    ([delta(finish="length")], llm.CutOff),
    ([delta("incomplete")], UnitError),
    ([{"error": "private"}], UnitError),
])
def test_failure_closes_response(monkeypatch, packets, error):
    reply = Response(packets)
    monkeypatch.setattr(requests, "post", lambda *a, **kw: reply)
    with pytest.raises(error):
        llm.ask("url", "key", "model", [], 30, stream=True)
    assert reply.closed


def test_detector_joins_subwords_and_ignores_short_repeats():
    detector = streaming.Detector(512)
    block = " ".join(map(str, range(550))) + " "
    detector.feed(block)
    detector.feed(block[:100])
    with pytest.raises(streaming.Repetition):
        for char in block[100:]:
            detector.feed(char)


def test_stream_enforces_elapsed_deadline():
    with pytest.raises(requests.ReadTimeout):
        streaming.read(Response([]), time.monotonic() - 1, 512)


def hunks(body, header="@@ -2 +2 @@"):
    return parse(f"diff --git a/a.py b/a.py\n{header}\n{body}\n")[0].hunks


def test_docstring_unit_includes_full_function_and_helper_with_real_coordinates():
    source = '''def helper():
    return 3

class C:
    @staticmethod
    async def f():
        """Returns two."""
        x = 1
        return helper()

    def untouched(self):
        """Other."""
        return 3
'''
    diff = hunks("-        return 2\n+        return helper()", "@@ -9 +9 @@")
    calls = [("commit", "a.py", diff, "")]
    git = SimpleNamespace(show=lambda *args: source)
    doc, markdown = review.plan(git, calls, {"docstrings": "check"}, {}, [])
    assert markdown[-1] is None
    target = doc[-1]
    assert target.name == "f" and list(target.documentation) == [7]
    assert target.helpers == {1: "def helper():", 2: "    return 3"}
    assert "@staticmethod" in doc[2][0].text and "untouched" not in doc[2][0].text
    assert list(review.changed(doc[2])) == [("old", 9), ("new", 9)]
    assert list(review.plan(git, calls, {}, {}, [])) == [markdown]
    assert fingerprint({}, {"question": "q"}) != fingerprint({}, {"question": "q", "docstrings": "check"})


def test_delete_only_and_unparseable_python():
    diff = hunks("-    raise ValueError()", "@@ -3 +2,0 @@")
    source = 'def f():\n    """Always raises."""\n    return 1\n'
    assert list(review._functions(source, diff, 1000))
    assert list(review._functions("def ?", diff, 1000)) == [("unparseable Python", None, None)]


def test_markdown_sections_keep_original_numbers_and_fall_back():
    text = "# A\nother\n# Options\n--new-option\n# B\nunrelated"
    result = review.sections(text, "a.py", hunks("+--new-option"))
    assert result == {3: "# Options", 4: "--new-option"}
    assert len(review.sections(text, "a.py", hunks("+other"))) == 6


def test_only_changed_evidence_and_current_docstring_are_accepted():
    diff = hunks(' """Returns 1."""\n+return 2', "@@ -1 +1,2 @@")
    _, refs = llm.prompt("q", "a.py", diff, {}, True)
    entry = {"reference": "L1", "evidence": "L2", "reason": "returns 2", "severity": "low"}
    entries, _ = llm.validate([entry, dict(entry, evidence="L1"), dict(entry, reference="L2"),
                               dict(entry, evidence="L9"), dict(entry, evidence=[])], refs)
    kept = review.validate(entries, refs, "a.py", diff, {}, review.Target("f", range(1, 2), {}), True)
    assert len(kept) == 1 and kept[0]["location"] == ("a.py", "new", 2)


def test_repetition_retries_with_reduced_context_then_without_thinking(monkeypatch):
    cfg = dict(model="m", url="u", stream=True, temperature=0.6)
    target = review.Target("f", range(2, 3), {10: "def helper(): ..."})
    attempts = []

    def ask(url, key, model, messages, timeout, tokens, effort, **kwargs):
        attempts.append((effort, "def helper" in messages[1]["content"]))
        if effort != "none":
            raise streaming.Repetition()
        return '{"findings":[]}'

    monkeypatch.setattr(llm, "ask", ask)
    monkeypatch.setattr(llm, "screen", lambda *a: True)
    notes = list(code._review(None, "repo", "documentation", dict(question="q", docstrings="d"),
                              cfg, "key", "step", "commit", "a.py", hunks("+pass"), set(),
                              code._noter("review_problems"), [0], target))
    assert attempts == [(None, True), (None, False), ("none", False)]
    assert "repeated" in notes[0].message


def test_security_benchmark_is_independent():
    for case in ("privacy", "redacted"):
        _, name, units = benchmark.prepare(case, None, {"reviews": {"security": {}}})
        assert name == "security" and len(units) == 1 and units[0][-1] is None


def test_related_hunk_is_scoped_to_commit_and_bounded():
    group = hunks("+def calculate():\n+    return 3", "@@ -0,0 +1,2 @@")
    index = review.links([("abc", "helper.py", group, "")])
    assert not review.support(index, "def", "a.py", "calculate()", 1000)
    assert not review.support(index, "abc", "a.py", "calculate()", 1)
    assert review.support(index, "abc", "a.py", "calculate()", 1000)[2][2] == "    return 3"


def test_midstream_socket_timeout_is_recoverable(monkeypatch):
    from urllib3.exceptions import ReadTimeoutError

    def fail(**kw):
        raise requests.ConnectionError(ReadTimeoutError(None, None, "private"))

    reply = Response([])
    reply.iter_lines = fail
    monkeypatch.setattr(requests, "post", lambda *a, **kw: reply)
    with pytest.raises(llm.ReadTimeout):
        llm.ask("url", "key", "model", [], 10, stream=True)
    assert reply.closed


def test_guard_optional_context_and_deduplicate(monkeypatch):
    cfg = dict(model="m", url="u", require_evidence=True)
    target = review.Target("f", range(2, 3), {10: "private"})
    sent = []

    def ask(url, key, model, messages, *args):
        sent.append(messages[1]["content"])
        finding = dict(reference="L1", evidence="L2", reason="mismatch", severity="low")
        return json.dumps({"findings": [finding, finding]})

    monkeypatch.setattr(llm, "ask", ask)
    monkeypatch.setattr(llm, "screen", lambda text, timeout: "private" not in text)
    diff = hunks(' """doc"""\n+return 2', "@@ -2 +2,2 @@")
    notes = list(code._review(None, "repo", "documentation", dict(question="q", docstrings="d"),
                              cfg, "key", "step", "commit", "a.py", diff, set(),
                              code._noter("review_problems"), [0], target, seen=set()))
    assert "private" not in sent[0] and len(notes) == 1
    assert notes[0].details == [{"evidence": {"file": "a.py", "side": "new", "line": 3}}]


def test_benchmark_counts_unavailable_usage_and_separates_categories():
    row = dict(expected=1, matched=1, missed=0, unmatched=1, known_false_positives=0, failures=0,
               units=1, calls=1, fallback=0, seconds=2.2, requests=[
                   dict(completion_tokens=None, prompt_tokens=None, reasoning_tokens=None)])
    totals = list(benchmark.summary([dict(row, review="security"), dict(row, review="documentation")]))
    assert [r["review"] for r in totals] == ["documentation", "security"]
    assert totals[0]["requests_without_usage"] == 1 and totals[1]["calls"] == 1


@pytest.mark.parametrize("used,expected", [(16000, llm.CutOff), (100, UnitError)])
def test_empty_stream_with_stop_only_triggers_fallback_at_limit(monkeypatch, used, expected):
    reply = Response([delta(finish="stop"), {"choices": [], "usage": {"completion_tokens": used}}])
    monkeypatch.setattr(requests, "post", lambda *a, **kw: reply)
    with pytest.raises(UnitError) as error:
        llm.ask("url", "key", "model", [], 10, max_tokens=16000, stream=True)
    assert type(error.value) is expected


def test_reasoning_only_stop_below_limit_recovers(monkeypatch):
    usage = {"completion_tokens": 12434, "completion_tokens_details": {"reasoning_tokens": 12434}}
    replies = iter([Response([delta(finish="stop"), {"choices": [], "usage": usage}]),
                    Response([delta('{"findings":[]}', finish="stop")])])
    efforts = []

    def post(url, **kwargs):
        efforts.append(kwargs["json"].get("reasoning_effort"))
        return next(replies)

    monkeypatch.setattr(requests, "post", post)
    monkeypatch.setattr(llm, "screen", lambda *args: True)
    notes = list(code._review(None, "repo", "security", dict(question="q"),
                              dict(model="m", url="u", stream=True), "key", "step", "commit",
                              "a.py", hunks("+pass"), set(), code._noter("review_problems"), [0]))
    assert efforts == [None, "none"]
    assert "contained only reasoning" in notes[0].message
