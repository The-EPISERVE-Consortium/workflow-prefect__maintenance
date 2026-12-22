from maintenance.config import load_config
from maintenance.findings import Finding
from maintenance.registry import REGISTRY, check
from maintenance.runner import ROOT, CheckResult, ItemResult


def config(tmp_path, text):
    path = tmp_path / "config.yaml"
    path.write_text(text)
    return load_config(path)


def test_check_registers_under_category_and_name():
    @check("demo", "one")
    def one(ctx, settings, cursor):
        return []

    assert REGISTRY["demo.one"].func is one
    del REGISTRY["demo.one"]


def test_unknown_check_in_config_is_a_finding(tmp_path):
    problems = config(tmp_path, "demo: {nope: {}}").problems
    assert [p.subject for p in problems] == ["demo.nope"]
    assert "unknown check in config" in problems[0].message


def test_item_limit_not_smaller_than_whole_falls_back(tmp_path):
    check("demo", "two")(lambda ctx, settings, cursor: [])
    c = config(tmp_path, "demo: {two: {timeout_seconds: 60, item_timeout_seconds: 60}}")
    assert [p.subject for p in c.problems] == ["demo.two"]
    assert c.timeout("demo.two") == 120
    assert c.item_timeout("demo.two") == 30
    del REGISTRY["demo.two"]


def test_defaults_without_config_lines(tmp_path):
    c = config(tmp_path, "")
    assert c.enabled("demo.x") and c.timeout("demo.x") == 120
    assert c.item_timeout("demo.x") == 30 and c.settings("demo.x") == {}
    assert c.problems == []


def test_finding_round_trip():
    f = Finding("a", "b", "info", "s", "m")
    assert Finding.from_dict(f.to_dict()) == f


def test_the_code_checks_have_longer_default_limits(tmp_path):
    c = config(tmp_path, "")
    assert (c.timeout("code.secrets"), c.item_timeout("code.secrets")) == (1800, 300)
    assert (c.timeout("code.dependencies"), c.item_timeout("code.dependencies")) == (3600, 600)
    assert (c.timeout("code.llm_review"), c.item_timeout("code.llm_review")) == (3600, 300)


def test_the_repository_config_of_both_code_checks_is_the_same():
    c = load_config(ROOT / "config.yaml")
    assert c.problems == []
    secrets, review = c.settings("code.secrets"), c.settings("code.llm_review")
    assert secrets["repositories"] == review["repositories"]
    assert sorted(secrets["repositories"]["forks"]) == [
        "ckanext-parquet", "episerve_doip_server", "epiworldjs", "matsim-episim"]
    assert [name for name, spec in review["reviews"].items() if spec.get("enabled", True)] == ["security", "bugs"]
    assert c.enabled("code.secrets") and c.enabled("code.dependencies")
    assert review["reviews"]["documentation"]["context"] == ["README.md", "CLAUDE.md"]
    assert "*.key" in review["exclude"] and len(c.settings("code.dependencies")["flow_images"]) == 7


def test_the_security_review_keeps_sensitive_test_files():
    reviews = load_config(ROOT / "config.yaml").settings("code.llm_review")["reviews"]
    assert not reviews["security"].get("production_only")
    assert reviews["bugs"]["production_only"]
