import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
import requests

from checks import health
from maintenance.cron import cron_interval
from maintenance.findings import Cursor, Finding, Incomplete

NOW = datetime.now(timezone.utc).replace(microsecond=0)
CURSOR = {"window": {"start": (NOW - timedelta(hours=24)).isoformat(), "end": NOW.isoformat(), "note": None}}


def iso(at):
    return at.strftime("%Y-%m-%dT%H:%M:%SZ")


def schedule(name, cron="0 3 * * *", paused=False):
    return {"metadata": {"name": name}, "spec": {"schedule": cron, "paused": paused}}


def backup(name, of, phase="Completed", ago=timedelta(hours=5), **status):
    at = iso(NOW - ago)
    return {"metadata": {"name": name, "labels": {"velero.io/schedule-name": of}, "creationTimestamp": at},
            "status": {"phase": phase, "startTimestamp": at, "completionTimestamp": at, **status}}


def k8s(**lists):
    def get(path):
        value = lists[path.rsplit("/", 1)[1]]
        if isinstance(value, Exception):
            raise value
        return value
    return SimpleNamespace(k8s=SimpleNamespace(list=get))


def split(items):
    items = list(items)
    return ([(f.subject, f.message) for f in items if isinstance(f, Finding)],
            [i for i in items if isinstance(i, (Cursor, Incomplete))])


def test_cron_interval():
    assert cron_interval("0 3 * * *") == timedelta(days=1)
    assert cron_interval("0 5 * * 0") == timedelta(weeks=1)
    assert cron_interval("20 * * * *") == timedelta(hours=1)


def test_backup_state():
    ctx = k8s(schedules=[schedule("paused", paused=True), schedule("old"), schedule("bad"),
                         schedule("good", "0 5 * * 0")],
              backups=[backup("p1", "paused"), backup("o1", "old", ago=timedelta(hours=31)),
                       backup("b1", "bad", ago=timedelta(hours=28)),
                       backup("b2", "bad", "PartiallyFailed", errors=2, warnings=3),
                       backup("g1", "good", ago=timedelta(days=7))])
    found, other = split(health.backups(ctx, {"schedules": ["gone", "paused", "old", "bad", "good"]}, CURSOR))
    assert [s for s, _ in found] == ["gone", "paused", "old", "bad"]
    assert "2 errors, 3 warnings" in found[3][1]
    assert [len(o.data["seen"]) for o in other] == [1]


def failed_events(backups, seen):
    ctx = k8s(schedules=[schedule("d")], backups=backups + [backup("new", "d", ago=timedelta(hours=1))])
    found, other = split(health.backups(ctx, {"schedules": ["d"]}, {"seen": seen}))
    return [s for s, _ in found], other[0].data["seen"]


def test_first_run_reports_failures_of_the_last_24_hours():
    found, seen = failed_events([backup("in", "d", "Failed", ago=timedelta(hours=20)),
                                 backup("out", "d", "Failed", ago=timedelta(hours=40))], None)
    assert found == ["in"] and len(seen) == 2


def test_a_failure_is_reported_once_however_old_its_times_are():
    """Velero gives no time of failure: a backup can fail long after the time it carries."""
    old = backup("slow", "d", ago=timedelta(days=3))
    _, seen = failed_events([old], None)
    failed = backup("slow", "d", "Failed", ago=timedelta(days=3))
    found, seen = failed_events([failed], seen)
    assert found == ["slow"]
    assert failed_events([failed], seen)[0] == []


def test_the_remembered_failures_fit_a_prefect_variable():
    many = [backup(f"weekly-openproject-2026122104{i:04}", "d", "Failed", ago=timedelta(days=2)) for i in range(900)]
    _, seen = failed_events(many, [])
    assert len(json.dumps(seen)) < 5000


@pytest.mark.parametrize("broken", ["schedules", "backups"])
def test_a_failing_list_raises_so_the_watermark_stays(broken):
    lists = {"schedules": [], "backups": []} | {broken: requests.HTTPError("500")}
    with pytest.raises(requests.HTTPError):
        list(health.backups(k8s(**lists), {"schedules": []}, CURSOR))


def certificate(name, days, ready="True"):
    return {"metadata": {"name": name, "namespace": "ns"},
            "status": {"notAfter": iso(NOW + timedelta(days=days, hours=1)),
                       "conditions": [{"type": "Ready", "status": ready}]}}


def test_certificates_and_hosts(monkeypatch):
    def expiry(host, port, timeout):
        if host == "down":
            raise OSError("refused")
        return NOW + timedelta(days={"soon": 5, "fine": 60}[host])

    monkeypatch.setattr(health, "tls_expiry", expiry)
    ctx = k8s(certificates=[certificate("a", 10), certificate("b", 20), certificate("c", 80, "False")])
    settings = {"warn_days": 14, "hosts": ["soon:443", "fine:443", "down:443"]}
    found, other = split(health.certificates(ctx, settings, None))
    assert [s for s, _ in found] == ["ns/a", "ns/c", "soon:443", "down:443"] and other == []


def test_hosts_are_checked_when_the_certificate_list_fails(monkeypatch):
    monkeypatch.setattr(health, "tls_expiry", lambda host, port, timeout: NOW + timedelta(days=1))
    ctx = k8s(certificates=requests.HTTPError("403"))
    found, other = split(health.certificates(ctx, {"hosts": ["h:443"]}, None))
    assert [s for s, _ in found] == ["certificates", "h:443"]
    assert [type(o) for o in other] == [Incomplete]


def test_certificates_of_ignored_namespaces_are_left_out():
    other = certificate("x", 2)
    other["metadata"]["namespace"] = "kube-system"
    ctx = k8s(certificates=[other, certificate("a", 2)])
    items = list(health.certificates(ctx, {"ignore_namespaces": ["kube-*"]}, None))
    assert [i.subject for i in items if hasattr(i, "subject")] == ["ns/a", "ns/a"]
    assert items[-1].what == "1 certificates, 0 hosts"


def reply(status=200, expires="2027-01-14 23:00:00 UTC"):
    return SimpleNamespace(status_code=status, headers={"github-authentication-token-expiration": expires} if expires else {})


@pytest.mark.parametrize("header, expected", [
    ("2027-01-14 23:00:00 UTC", datetime(2027, 1, 14, 23, tzinfo=timezone.utc)),
    ("2027-01-15 00:00:00 +0100", datetime(2027, 1, 14, 23, tzinfo=timezone.utc)),
    (None, None)])
def test_token_expiry_reads_the_github_header(monkeypatch, header, expected):
    monkeypatch.setattr(health.requests, "get", lambda url, headers, timeout: reply(expires=header))
    assert health.token_expiry("t", 30) == expected


def test_token_expiry_of_a_rejected_token(monkeypatch):
    monkeypatch.setattr(health.requests, "get", lambda url, headers, timeout: reply(401, None))
    with pytest.raises(PermissionError):
        health.token_expiry("t", 30)


def token_check(monkeypatch, expiry, env={"GITHUB_TOKEN": "secret-value"}):
    def fake(token, timeout):
        assert token == "secret-value"
        if isinstance(expiry, Exception):
            raise expiry
        return expiry
    monkeypatch.setattr(health, "token_expiry", fake)
    monkeypatch.setattr(health.os, "environ", env)
    items = list(health.github_token(None, {"warn_days": 14}, None))
    found = [(f.severity, f.message) for f in items if isinstance(f, Finding)]
    tested = [(t.result, t.detail) for t in items if type(t).__name__ == "Tested"]
    return found, tested, [i for i in items if isinstance(i, Incomplete)]


def test_token_expiring_soon_is_a_warning(monkeypatch):
    found, tested, _ = token_check(monkeypatch, NOW + timedelta(days=10))
    assert found == [("warning", f"expires {NOW + timedelta(days=10):%Y-%m-%d}, renew it in GitHub")]
    assert tested[0][0] == "warning"


def test_token_with_time_left_is_ok(monkeypatch):
    found, tested, _ = token_check(monkeypatch, NOW + timedelta(days=24))
    assert found == [] and tested == [("ok", f"expires {NOW + timedelta(days=24):%Y-%m-%d}")]


def test_token_without_expiry_is_ok(monkeypatch):
    found, tested, _ = token_check(monkeypatch, None)
    assert found == [] and tested == [("ok", "no expiry date")]


def test_rejected_token_is_critical(monkeypatch):
    found, _, _ = token_check(monkeypatch, PermissionError())
    assert found == [("critical", "GitHub rejects the token (expired or revoked)")]


def test_missing_token_is_a_warning(monkeypatch):
    found, _, _ = token_check(monkeypatch, None, env={})
    assert found == [("warning", "GITHUB_TOKEN is not set in the flow run")]


def test_github_not_reachable_leaves_the_check_incomplete(monkeypatch):
    found, _, incomplete = token_check(monkeypatch, requests.ConnectionError("down"))
    assert found == [("warning", "GitHub not reachable (ConnectionError)")] and len(incomplete) == 1
