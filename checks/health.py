"""Backups and certificates."""
import socket
import ssl
from datetime import datetime, timedelta, timezone

import requests

from maintenance.context import Unreachable
from maintenance.cron import cron_interval
from maintenance.findings import Cursor, Finding, Incomplete
from maintenance.registry import check

VELERO = "/apis/velero.io/v1/namespaces/velero"
FAILED = {"PartiallyFailed", "Failed", "FailedValidation"}
LATE = timedelta(hours=6)


def _time(backup: dict) -> datetime:
    status = backup.get("status", {})
    return datetime.fromisoformat(status.get("completionTimestamp") or status.get("startTimestamp")
                                  or backup["metadata"]["creationTimestamp"])


def _outcome(backup: dict) -> str:
    status = backup["status"]
    return (f"backup {backup['metadata']['name']} {status['phase']}: "
            f"{status.get('errors', 0)} errors, {status.get('warnings', 0)} warnings")


@check("health", "backups", needs=("window",))
def backups(ctx, settings, cursor):
    def warn(subject, message):
        return Finding("health", "backups", "warning", subject, message)

    schedules = {s["metadata"]["name"]: s for s in ctx.k8s.list(f"{VELERO}/schedules")}
    every = ctx.k8s.list(f"{VELERO}/backups")
    now = datetime.now(timezone.utc)
    reported = set()
    for name in settings.get("schedules", []):
        if name not in schedules:
            yield warn(name, "backup schedule is missing")
            continue
        spec = schedules[name]["spec"]
        if spec.get("paused"):
            yield warn(name, "backup schedule is paused")
            continue
        own = sorted((b for b in every
                      if b["metadata"].get("labels", {}).get("velero.io/schedule-name") == name), key=_time)
        if own and own[-1].get("status", {}).get("phase") in FAILED:
            reported.add(own[-1]["metadata"]["name"])
            yield warn(name, f"newest {_outcome(own[-1])}")
        done = [b for b in own if b.get("status", {}).get("phase") == "Completed"]
        if not done:
            yield warn(name, "no completed backup")
        elif now - _time(done[-1]) > cron_interval(spec["schedule"]) + LATE:
            yield warn(name, f"last completed backup is from {_time(done[-1]):%Y-%m-%d %H:%M} UTC")

    start = datetime.fromisoformat(cursor["window"]["start"])
    end = datetime.fromisoformat(cursor["window"]["end"])
    for backup in sorted(every, key=_time):
        name = backup["metadata"]["name"]
        if backup.get("status", {}).get("phase") in FAILED and name not in reported and start < _time(backup) <= end:
            yield warn(name, _outcome(backup))
    yield Cursor({"watermark": end.isoformat()})


def tls_expiry(host: str, port: int) -> datetime:
    with socket.create_connection((host, port), timeout=30) as raw:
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
    for item in found:
        name = f"{item['metadata']['namespace']}/{item['metadata']['name']}"
        status = item.get("status", {})
        ready = any(c["type"] == "Ready" and c["status"] == "True" for c in status.get("conditions", []))
        expires = status.get("notAfter")
        if expires and datetime.fromisoformat(expires) < soon:
            yield warn(name, f"expires {expires[:10]}")
        elif not ready:
            yield warn(name, "certificate is not Ready")
    for entry in settings.get("hosts", []):
        host, port = entry.rsplit(":", 1)
        try:
            expires = tls_expiry(host, int(port))
        except (OSError, ValueError, KeyError) as exc:
            yield warn(entry, f"TLS check failed ({type(exc).__name__})")
            continue
        if expires < soon:
            yield warn(entry, f"expires {expires:%Y-%m-%d}")
