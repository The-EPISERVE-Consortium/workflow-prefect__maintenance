from maintenance import local
from maintenance.findings import Finding
from maintenance.runner import CheckResult, ItemResult


def test_an_item_check_runs_with_back_and_only_and_prints_items(monkeypatch, capsys):
    seen = {}

    def run_checks(keys, config, spec, cursors):
        seen.update(cursors)
        found = Finding("code", "secrets", "critical", "repo@abc f:1", "possible secret (x)")
        return {keys[0]: CheckResult(keys[0], "ok", True, items={
            "repo": ItemResult(started=True, done=True, ok=True, findings=[found]),
            "other": ItemResult(started=True, done=True, ok=False, reason="git clone failed (128)")})}

    monkeypatch.setattr(local, "run_checks", run_checks)
    local.main(["code.secrets", "--back", "5", "--only", "repo", "--only", "other"])
    assert seen["code.secrets"]["items"] == {} and seen["code.secrets"]["back"] == 5
    assert seen["code.secrets"]["only"] == ["repo", "other"]
    out = capsys.readouterr().out
    assert "critical repo@abc f:1: possible secret (x)" in out
    assert "repo: ok" in out and "other: git clone failed (128)" in out
