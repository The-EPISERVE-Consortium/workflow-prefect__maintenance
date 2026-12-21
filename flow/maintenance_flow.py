"""Nightly maintenance flow. No Prefect SDK call is made before the mail is sent."""
import logging
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import requests
from prefect import flow
from prefect.runtime import flow_run

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from maintenance.config import load_config  # noqa: E402
from maintenance.context import Context, context_spec  # noqa: E402
from maintenance.cursors import rest_store  # noqa: E402
from maintenance.mail import read_mail_settings, send  # noqa: E402
from maintenance.nightly import Deps, nightly, send_test_mail  # noqa: E402
from maintenance.runner import run_checks  # noqa: E402
from maintenance.sanitize import Sanitizer  # noqa: E402

SECRET_NAME = re.compile(r"PASSWORD|TOKEN|SECRET|SALT|WEBHOOK|API_KEY|ACCESS_KEY")


def own_secrets(env) -> list:
    """Values of the flow's own secrets; short ones would mask ordinary text."""
    return [value for name, value in env.items() if SECRET_NAME.search(name) and len(value) >= 6]


def log_to_stdout() -> None:
    """To the pod log only. Prefect already configures the root logger, at WARNING."""
    log = logging.getLogger("maintenance")
    log.setLevel(logging.INFO)
    log.propagate = False
    if not log.handlers:
        log.addHandler(logging.StreamHandler(sys.stdout))


@flow(name="maintenance", timeout_seconds=7200, log_prints=False)
def maintenance(config_path: str = "config.yaml", test_mail: bool = False, debug: bool = False):
    log_to_stdout()
    now = datetime.now(timezone.utc)
    spec = context_spec(os.environ)
    try:
        settings = read_mail_settings(Context(spec).k8s.get)
    except Exception as exc:
        settings, unreadable = None, type(exc).__name__

    def send_mail(message):
        if settings is None:
            raise RuntimeError(f"mail settings not readable: {unreadable}")
        send(message, settings)

    if test_mail:
        send_test_mail(send_mail, now)
        return

    def artifact(text):
        requests.post(spec["prefect"].rstrip("/") + "/artifacts/", timeout=30, json={
            "key": "maintenance-findings", "type": "markdown", "data": text,
            "flow_run_id": flow_run.id}).raise_for_status()

    secrets = own_secrets(os.environ) + ([settings.password] if settings else [])
    nightly(load_config(ROOT / config_path), Deps(
        rest_store(spec["prefect"]), run_checks, Sanitizer(secrets), send_mail, artifact, spec, now, debug))
