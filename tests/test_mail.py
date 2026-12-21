import base64
import json
from datetime import datetime, timezone

from maintenance.findings import Finding
from maintenance.mail import MailSettings, build_message, read_mail_settings, send

NOW = datetime(2026, 12, 22, 7, 0, tzinfo=timezone.utc)


def f(category="flows", check="failed_runs", severity="warning", subject="s", message="m"):
    return Finding(category, check, severity, subject, message)


def body(message):
    return message.get_body().get_content()


def test_nothing_to_report_is_no_mail():
    assert build_message([], [], NOW, all_clear=False) is None


def test_all_clear():
    assert "no findings" in build_message([], [], NOW, all_clear=True)["Subject"]


def test_a_note_alone_is_mailed():
    assert "window is cut" in body(build_message([], ["window is cut"], NOW, all_clear=False))


def test_grouped_by_category_most_severe_first():
    text = body(build_message([f("alpha", severity="info", subject="a1"),
                               f("beta", subject="b1"),
                               f("beta", severity="critical", subject="b2")], [], NOW, False))
    assert text.index("b2") < text.index("b1") < text.index("a1")
    assert text.index("beta") < text.index("alpha")


def test_line_limits():
    many = [f(check=f"c{c}", subject=f"c{c}-{i}") for c in range(15) for i in range(30)]
    text = body(build_message(many, [], NOW, False))
    lines = [line for line in text.splitlines() if line.startswith("- ")]
    assert len(lines) == 200
    assert sum(line.split()[2].startswith("c0-") for line in lines) == 20
    assert "and 10 more" in text and "findings.json" in text


def test_findings_json_attachment_has_every_finding():
    many = [f(subject=str(i)) for i in range(50)]
    part = next(build_message(many, [], NOW, False).iter_attachments())
    assert part.get_filename() == "findings.json"
    assert len(json.loads(part.get_content())) == 50


def test_settings_come_from_the_secret():
    values = {"host": "h", "port": "587", "user": "u", "password": "p", "to": "t"}
    asked = []

    def k8s_get(path):
        asked.append(path)
        return {"data": {k: base64.b64encode(v.encode()).decode() for k, v in values.items()}}

    assert read_mail_settings(k8s_get) == MailSettings("h", 587, "u", "p", "t")
    assert asked == ["/api/v1/namespaces/default/secrets/maintenance-mail"]


def test_send_uses_starttls_and_login():
    calls = []

    class Smtp:
        def __init__(self, host, port, timeout):
            calls.append(("connect", host, port, timeout))

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def starttls(self, context):
            calls.append(("tls", context is not None))

        def login(self, user, password):
            calls.append(("login", user, password))

        def send_message(self, message):
            calls.append(("send", message["From"], message["To"]))

    send(build_message([f()], [], NOW, False), MailSettings("h", 587, "u", "p", "t"), smtp=Smtp)
    assert calls == [("connect", "h", 587, 30), ("tls", True), ("login", "u", "p"), ("send", "u", "t")]


def test_every_mail_links_the_report():
    url = "https://prefect.episerve.zib.de/artifacts/key/maintenance-findings"
    for message in (build_message([f()], [], NOW, False), build_message([], [], NOW, True),
                    build_message([], ["note"], NOW, False)):
        assert url in body(message)
