"""The report mail."""
import base64
import json
import smtplib
import ssl
from dataclasses import dataclass
from datetime import datetime
from email.message import EmailMessage
from itertools import groupby

from maintenance.findings import SEVERITIES, Finding

PER_CHECK, IN_ALL, LINE = 20, 200, 300
# the public address: the flow itself talks to Prefect inside the cluster
REPORT = "https://prefect.episerve.zib.de/artifacts/key/maintenance-findings"


@dataclass(frozen=True)
class MailSettings:
    host: str
    port: int
    user: str
    password: str
    to: str


def read_mail_settings(k8s_get) -> MailSettings:
    data = k8s_get("/api/v1/namespaces/default/secrets/maintenance-mail")["data"]
    value = {key: base64.b64decode(data[key]).decode().strip() for key in data}
    return MailSettings(value["host"], int(value["port"]), value["user"], value["password"], value["to"])


def _body(findings: list, notes: list) -> str:
    rank = SEVERITIES.index
    worst = {}
    for f in findings:
        worst[f.category] = min(worst.get(f.category, len(SEVERITIES)), rank(f.severity))
    ordered = sorted(findings, key=lambda f: (worst[f.category], f.category, f.check, rank(f.severity), f.subject))

    out = [f"note: {note}" for note in notes]
    listed = 0
    for (category, check), group in groupby(ordered, key=lambda f: (f.category, f.check)):
        group = list(group)
        shown = group[:max(0, min(PER_CHECK, IN_ALL - listed))]
        listed += len(shown)
        out += ["", f"== {category}.{check} ({len(group)}) =="]
        out += [f"- {f.severity} {f.subject} {' '.join(f.message.split())}"[:LINE] for f in shown]
        if len(group) > len(shown):
            out.append(f"  and {len(group) - len(shown)} more, see findings.json")
    out += ["", "findings.json has the details of every finding."]
    return "\n".join(out).strip() + "\n"


def build_message(findings: list, notes: list, now: datetime, all_clear: bool) -> EmailMessage | None:
    if not findings and not notes and not all_clear:
        return None
    if findings:
        counts = ", ".join(f"{n} {s}" for s in SEVERITIES if (n := sum(f.severity == s for f in findings)))
        summary = f"{len(findings)} findings ({counts})"
    else:
        summary = "no findings"
    message = EmailMessage()
    message["Subject"] = f"[EPISERVE maintenance] {now:%Y-%m-%d}: {summary}"
    text = _body(findings, notes) if findings or notes else "No findings.\n"
    message.set_content(f"{text}\nFull report of the latest run: {REPORT}\n")
    if findings:
        message.add_attachment(json.dumps([f.to_dict() for f in findings], indent=2).encode(),
                               maintype="application", subtype="json", filename="findings.json")
    return message


def send(message: EmailMessage, settings: MailSettings, smtp=smtplib.SMTP) -> None:
    del message["From"], message["To"]
    message["From"], message["To"] = settings.user, settings.to
    with smtp(settings.host, settings.port, timeout=30) as server:
        server.starttls(context=ssl.create_default_context())
        server.login(settings.user, settings.password)
        server.send_message(message)
