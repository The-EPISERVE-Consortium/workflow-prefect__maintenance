"""Findings carry their full detail for findings.json; the mail only gives the overview."""
import json
from datetime import datetime

from maintenance.findings import Finding
from maintenance.mail import build_message
from maintenance.sanitize import Sanitizer
from tests.test_checks_dependencies import A, DIGEST_A, World, pod
from tests.test_sanitize import fake, real

NOW = datetime(2026, 12, 21, 8, 0)
ROW = {"id": "CVE-1", "severity": "CRITICAL", "package": "openssl", "installed": "1.0", "fixed": "1.1"}


def test_details_are_part_of_the_dict_only_when_there_are_some():
    plain = Finding("c", "k", "info", "s", "m")
    assert plain.to_dict() == {"category": "c", "check": "k", "severity": "info", "subject": "s", "message": "m"}
    rich = Finding("c", "k", "info", "s", "m", details=[ROW])
    assert Finding.from_dict(json.loads(json.dumps(rich.to_dict()))).details == [ROW]
    assert hash(rich) == hash(Finding("c", "k", "info", "s", "m"))


def test_an_image_finding_is_an_overview_with_every_vulnerability_as_detail(tmp_path, monkeypatch):
    world = World(tmp_path, monkeypatch, [pod("p", A)])
    (found,) = [i for i in world.run() if isinstance(i, Finding) and i.severity != "info"]
    assert found.message == "1 critical, 1 high with a fix; every vulnerability is in findings.json"
    assert found.details == [
        {"id": "CVE-1", "severity": "CRITICAL", "package": "openssl", "installed": "1.0", "fixed": "1.1",
         "target": "os", "advisory": ""},
        {"id": "CVE-2", "severity": "HIGH", "package": "zlib", "installed": "1.0", "fixed": "1.1",
         "target": "os", "advisory": ""}]
    assert found.subject == f"docker.io/x/app@sha256:{DIGEST_A[:12]}"


def test_a_very_large_image_lists_a_limited_number_of_vulnerabilities(tmp_path, monkeypatch):
    from checks import code
    monkeypatch.setattr(code, "DETAILS", 1)
    world = World(tmp_path, monkeypatch, [pod("p", A)])
    (found,) = [i for i in world.run() if isinstance(i, Finding) and i.severity != "info"]
    assert [d["id"] for d in found.details] == ["CVE-1", "…"]
    assert found.details[-1]["omitted"] == 1 and "1 not listed" in found.message


def test_the_mail_says_the_attachment_has_the_details_and_carries_them():
    finding = Finding("code", "dependencies", "critical", "img", "1 critical, 0 high with a fix", details=[ROW])
    message = build_message([finding], [], NOW, False)
    assert "findings.json has the details of every finding" in message.get_body().get_content()
    (part,) = message.iter_attachments()
    assert json.loads(part.get_content())[0]["details"] == [ROW]


@real
def test_details_are_sanitized_like_the_message():
    row = {**ROW, "package": "pkg hunter2x"}
    cleaned, withheld = Sanitizer(["hunter2x"]).findings([Finding("c", "k", "info", "s", "m", details=[row])])
    assert not withheld and cleaned[0].details == [{**ROW, "package": "pkg ***"}]


def test_details_that_cannot_be_cleaned_are_withheld_with_the_finding(tmp_path):
    sanitizer = Sanitizer([], gitleaks=fake(tmp_path, "exit 1\n"), timeout=1)
    cleaned, withheld = sanitizer.findings([Finding("c", "k", "info", "s", "m", details=[ROW])])
    assert withheld and cleaned[0].details == [] and cleaned[0].message == "output withheld: sanitizing failed"
