from maintenance.config import load_config
from maintenance.findings import Finding
from maintenance.registry import REGISTRY, check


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
