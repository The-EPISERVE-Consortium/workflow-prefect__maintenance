import json
from types import SimpleNamespace

import pytest

from checks import code
from maintenance import llm, review, selection, verification
from maintenance.diffs import parse
from maintenance.steps import UnitError


def change(path, text):
    return parse(f"diff --git a/{path} b/{path}\n@@ -0,0 +1 @@\n+{text}\n")[0].hunks


def test_filters_are_review_specific():
    normal = change("test_math.py", "assert f(1) == 1")
    sensitive = change("test_auth.py", "assert login(user)")
    assert selection.skip(None, "sha", "tests/test_math.py", normal, False, 10)
    assert selection.skip(None, "sha", "tests/test_auth.py", sensitive, True, 10)
    assert selection.skip(None, "sha", "tests/setup.js", sensitive, False, 10) is None
    assert selection.skip(None, "sha", "generated.min.js", normal, False, 10)
    assert selection.skip(None, "sha", "src/specs/logic.js", normal, True, 10) is None


def test_syntax_filter_preserves_changed_literals():
    files = {"before": "x=1", "after": "# comment\nx = 1"}
    git = SimpleNamespace(is_merge=lambda _: False, parent=lambda _: "before",
                          size=lambda *a: 3, show=lambda rev, _: files[rev])
    assert selection.skip(git, "after", "a.py", [], True, 100)
    files["after"] = "x = 2"
    assert not selection.skip(git, "after", "a.py", [], True, 100)


def test_selective_markdown_keeps_public_fallback():
    text = "# Service\nUses HTTP."
    assert not review.sections(text, "internal.py", change("internal.py", "_impl()"), True)
    assert review.sections(text, "api.py", change("api.py", "def connect():"), True)
    assert review.sections(text, "cfg.yaml", change("cfg.yaml", "timeout: 30"), True)


def test_markdown_references_respect_exclusions():
    git = SimpleNamespace(size=lambda *a: 8, show=lambda *a: "return 2")
    diff = change("README.md", "Run `private.py` or `app/main.py`")
    assert selection.documented_source(git, "sha", diff, {"exclude": ["private.py"]}) == ("app/main.py", "return 2")


def test_context_keeps_decorators_imports_and_helper():
    source = "import os\n@protected\ndef route():\n    return helper()\ndef helper():\n    return 2\n" + "#" * 16000
    group = parse("diff --git a/a.py b/a.py\n@@ -4 +4 @@\n-    return 1\n+    return helper()\n")[0].hunks
    assert list(selection.source_context(source, "a.py", group, 500)) == list(range(1, 7))
    assert selection.source_context("x=1", "a.py", group, 500) == {1: "x=1"}


def test_groups_and_citations_cannot_cross_commit_or_size_limit():
    a, b = change("api/a.py", "check(user)"), change("auth/b.py", "def check(user): pass")
    calls = [("one", "api/a.py", a, ""), ("one", "auth/b.py", b, ""), ("two", "auth/b.py", b, "")]
    groups = list(selection.groups(calls, 500))
    assert len(groups) == 2 and len(list(selection.groups(calls, 10))) == 3
    others = groups[0][-1].others
    messages, refs = llm.prompt("q", "api/a.py", a, {}, True, others)
    assert messages[1]["content"].count("<<<DIFF") == 2
    entry = dict(reference="L2", evidence="L2", reason="impact")
    kept, _ = llm.validate([entry], refs)
    assert review.validate(kept, refs, "api/a.py", a, {}, None, True, others)[0]["location"] == ("auth/b.py", "new", 1)


def test_batch_screening_verification_and_cache(monkeypatch):
    cfg = dict(model="m", url="u", verify_findings=True, require_evidence=True)
    git = SimpleNamespace(show=lambda rev, file: "private" if file == "b.py" else "full source")
    attempts, cache = [], {}
    monkeypatch.setattr(llm, "screen", lambda text, timeout: "private" not in text)

    def ask(url, key, model, messages, *args, **kwargs):
        attempts.append(messages)
        assert "private" not in str(messages)
        if kwargs.get("verifying"):
            return json.dumps({"verdicts": [dict(id=1, status="uncertain", reason="caller missing"),
                                            dict(id=2, status="unsupported", reason="protected")]})
        return json.dumps({"findings": [dict(reference="L1", evidence="L1", reason=r, severity="high")
                                         for r in ("first", "second")]})

    monkeypatch.setattr(llm, "ask", ask)
    for commit in ("one", "two"):
        target = selection.Batch([("b.py", change("b.py", "public")), ("c.py", change("c.py", "private"))])
        result = list(code._review(git, "repo", "security", {"question": "q"}, cfg, "key", commit, commit,
                                   "a.py", change("a.py", "x"), set(), code._noter("review_problems"),
                                   [0], target, cache=cache))
        findings = [f for f in result if f.check == "llm_review.security"]
        assert len(findings) == 1 and findings[0].message.startswith("unverified")
        assert findings[0].subject.startswith("repo@" + commit)
    assert len(attempts) == 2 and "full source" in str(attempts[0])


def test_verification_rejects_duplicate_or_missing_ids():
    item = dict(id=1, status="confirmed", reason="L1")
    for items in ([item], [item, item], [item, dict(item, id=2, status="other")]):
        with pytest.raises(UnitError):
            verification.verdicts(json.dumps({"verdicts": items}), 2)


def test_candidates_cannot_bypass_screening(monkeypatch):
    monkeypatch.setattr(llm, "screen", lambda *a: False)
    with pytest.raises(UnitError, match="possible secret"):
        verification.verify([dict(reference="L1", reason="secret")], [], pytest.fail, 10)


def test_bug_review_skips_prose_and_tests_even_with_security_keywords():
    for path in ("README.md", "tests/test_login.py"):
        assert selection.skip(None, "sha", path, change(path, "login(user)"), False, 100,
                              production_only=True)


@pytest.mark.parametrize("status", ["confirmed", "uncertain", "unsupported"])
def test_bug_review_requires_verified_changed_line(monkeypatch, status):
    from maintenance import benchmark

    cfg = benchmark.load_config(benchmark.ROOT / "config.yaml").settings("code.llm_review")
    git, name, units = benchmark.prepare("past-end", None, cfg)
    assert name == "bugs" and len(units) == 1
    commit, path, group, _, target = units[0]
    requests = []

    def ask(url, key, model, messages, *args, **kwargs):
        requests.append(messages)
        if kwargs.get("verifying"):
            return json.dumps({"verdicts": [dict(id=1, status=status, reason="L5 indexes past the end")]})
        assert "[L5] +    return values[len(values)]" in messages[1]["content"]
        assert "<<<FILE stats.py" in messages[1]["content"]
        finding = dict(reference="L5", evidence="L5", reason="last([1]) raises IndexError", severity="high")
        return json.dumps({"findings": [finding, dict(finding, evidence="L1")]})

    monkeypatch.setattr(llm, "ask", ask)
    monkeypatch.setattr(llm, "screen", lambda *a: True)
    results = list(code._review(git, "repo", name, cfg["reviews"][name], cfg, "key", commit, commit,
                                path, group, set(), code._noter("review_problems"), [0], target))
    findings = [f for f in results if f.check == "llm_review.bugs"]
    assert len(requests) == 2 and len(findings) == int(status == "confirmed")
    if findings:
        assert findings[0].subject.endswith("stats.py:new4")
        assert findings[0].details[-1]["verification"] == "confirmed"
