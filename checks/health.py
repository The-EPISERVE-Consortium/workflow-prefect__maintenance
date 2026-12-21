"""Backups, certificates and the GitHub token."""
import os
import socket
import ssl
from datetime import datetime, timedelta, timezone
from fnmatch import fnmatch
from hashlib import sha1

import requests

from maintenance.context import Unreachable
from maintenance.cron import cron_interval
from maintenance.findings import Cursor, Examined, Finding, Incomplete, Tested
from maintenance.registry import check

VELERO = "/apis/velero.io/v1/namespaces/velero"
FAILED = {"PartiallyFailed", "Failed", "FailedValidation"}
LATE = timedelta(hours=6)
FIRST = timedelta(hours=24)  # what the first run reports of past failures
REMEMBERED = 300  # a Prefect variable holds 5000 characters


def _time(backup: dict) -> datetime:
    status = backup.get("status", {})
    return datetime.fromisoformat(status.get("completionTimestamp") or status.get("startTimestamp")
                                  or backup["metadata"]["creationTimestamp"])


def _outcome(backup: dict) -> str:
    status = backup["status"]
    return (f"backup {backup['metadata']['name']} {status['phase']}: "
            f"{status.get('errors', 0)} errors, {status.get('warnings', 0)} warnings")


@check("health", "backups", needs=("seen",))
def backups(ctx, settings, cursor):
    def warn(subject, message):
        return Finding("health", "backups", "warning", subject, message)

    schedules = {s["metadata"]["name"]: s for s in ctx.k8s.list(f"{VELERO}/schedules")}
    every = ctx.k8s.list(f"{VELERO}/backups")
    now = datetime.now(timezone.utc)
    reported = set()
    for name in settings.get("schedules", []):
        problems, detail = [], ""
        if name not in schedules:
            problems.append("backup schedule is missing")
        elif schedules[name]["spec"].get("paused"):
            problems.append("backup schedule is paused")
        else:
            own = sorted((b for b in every
                          if b["metadata"].get("labels", {}).get("velero.io/schedule-name") == name), key=_time)
            if own and own[-1].get("status", {}).get("phase") in FAILED:
                reported.add(own[-1]["metadata"]["name"])
                problems.append(f"newest {_outcome(own[-1])}")
            done = [b for b in own if b.get("status", {}).get("phase") == "Completed"]
            if not done:
                problems.append("no completed backup")
            else:
                detail = f"last completed {_time(done[-1]):%Y-%m-%d %H:%M} UTC, {len(own)} backups kept"
                if now - _time(done[-1]) > cron_interval(schedules[name]["spec"]["schedule"]) + LATE:
                    problems.append(f"last completed backup is from {_time(done[-1]):%Y-%m-%d %H:%M} UTC")
        for problem in problems:
            yield warn(name, problem)
        yield Tested(name, "warning" if problems else "ok", "; ".join(problems) or detail)

    # Velero records no time of failure, so failed backups are remembered, not judged by a window.
    seen = (cursor or {}).get("seen")
    failed = []
    for backup in sorted(every, key=_time):
        if backup.get("status", {}).get("phase") not in FAILED:
            continue
        name = backup["metadata"]["name"]
        mark = sha1(name.encode()).hexdigest()[:10]
        failed.append(mark)
        new = mark not in seen if seen is not None else _time(backup) > now - FIRST
        if new and name not in reported:
            yield warn(name, _outcome(backup))
        yield Tested(name, "warning" if new else "ok", _outcome(backup) + ("" if new else " (reported before)"))
    yield Examined(f"{len(settings.get('schedules', []))} schedules, {len(every)} backups")
    yield Cursor({"seen": failed[-REMEMBERED:]})


def tls_expiry(host: str, port: int, timeout: int = 30) -> datetime:
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as tls:
            seconds = ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"])
    return datetime.fromtimestamp(seconds, timezone.utc)


@check("health", "certificates")
def certificates(ctx, settings, cursor):
    days = settings.get("warn_days", 14)
    soon = datetime.now(timezone.utc) + timedelta(days=days)

    def warn(subject, message):
        return Finding("health", "certificates", "warning", subject, message)

    try:
        found = ctx.k8s.list("/apis/cert-manager.io/v1/certificates")
    except (requests.RequestException, Unreachable) as exc:
        found = []
        yield warn("certificates", f"cert-manager certificates not readable ({type(exc).__name__})")
        yield Incomplete("certificates not readable")
    ignored = settings.get("ignore_namespaces", [])  # certificates that are not the platform's own
    found = [c for c in found if not any(fnmatch(c["metadata"]["namespace"], pattern) for pattern in ignored)]
    for item in found:
        name = f"{item['metadata']['namespace']}/{item['metadata']['name']}"
        status = item.get("status", {})
        ready = any(c["type"] == "Ready" and c["status"] == "True" for c in status.get("conditions", []))
        expires = status.get("notAfter")
        problem = None
        if expires and datetime.fromisoformat(expires) < soon:
            problem = f"expires {expires[:10]}"
        elif not ready:
            problem = "certificate is not Ready"
        if problem:
            yield warn(name, problem)
        yield Tested(name, "warning" if problem else "ok",
                     problem or (f"expires {expires[:10]}" if expires else "Ready"))
    for entry in settings.get("hosts", []):
        host, port = entry.rsplit(":", 1)
        try:
            expires = tls_expiry(host, int(port), settings.get("item_timeout_seconds", 30))
        except (OSError, ValueError, KeyError) as exc:
            yield warn(entry, f"TLS check failed ({type(exc).__name__})")
            yield Tested(entry, "warning", "TLS check failed")
            continue
        if expires < soon:
            yield warn(entry, f"expires {expires:%Y-%m-%d}")
        yield Tested(entry, "warning" if expires < soon else "ok", f"expires {expires:%Y-%m-%d}")
    yield Examined(f"{len(found)} certificates, {len(settings.get('hosts', []))} hosts")


def token_expiry(token: str, timeout: int = 30) -> datetime | None:
    """When GitHub says the token expires; None for a token without expiry date."""
    reply = requests.get("https://api.github.com/user", timeout=timeout,
                         headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"})
    if reply.status_code == 401:
        raise PermissionError("token rejected")
    header = reply.headers.get("github-authentication-token-expiration")
    if not header:
        return None
    return datetime.strptime(header.replace("UTC", "+0000"), "%Y-%m-%d %H:%M:%S %z").astimezone(timezone.utc)


@check("health", "github_token")
def github_token(ctx, settings, cursor):
    """The cluster's GitHub token (flow runs, agents) stops everything that clones or pushes when it expires."""
    name = settings.get("env", "GITHUB_TOKEN")

    def finding(severity, message):
        return Finding("health", "github_token", severity, name, message)

    token = os.environ.get(name)
    if not token:
        yield finding("warning", f"{name} is not set in the flow run")
        yield Tested(name, "warning", "not set")
        return
    yield Examined("1 token")
    try:
        expires = token_expiry(token, settings.get("item_timeout_seconds", 30))
    except PermissionError:
        yield finding("critical", "GitHub rejects the token (expired or revoked)")
        yield Tested(name, "critical", "rejected by GitHub")
        return
    except requests.RequestException as exc:
        yield finding("warning", f"GitHub not reachable ({type(exc).__name__})")
        yield Tested(name, "warning", "not checked")
        yield Incomplete("GitHub not reachable")
        return
    if expires is None:
        yield Tested(name, "ok", "no expiry date")
        return
    soon = expires < datetime.now(timezone.utc) + timedelta(days=settings.get("warn_days", 14))
    if soon:
        yield finding("warning", f"expires {expires:%Y-%m-%d}, renew it in GitHub")
    yield Tested(name, "warning" if soon else "ok", f"expires {expires:%Y-%m-%d}")
