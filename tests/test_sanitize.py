import base64
import os
import secrets
import shutil
import stat
import string

import pytest

from maintenance.findings import Finding
from maintenance.sanitize import SanitizeError, Sanitizer


def token():
    return "ghp_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))


def fake(tmp_path, body):
    path = tmp_path / "gitleaks"
    path.write_text("#!/bin/sh\ncat >/dev/null\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return str(path)


real = pytest.mark.skipif(not shutil.which("gitleaks") and os.environ.get("REQUIRE_GITLEAKS") != "1",
                          reason="gitleaks not installed")


@real
def test_real_gitleaks_masks_every_occurrence():
    t = token()
    text = f'line one\nü token = "{t}"\nagain {t}\n'
    cleaned = Sanitizer([]).clean(text)
    assert t not in cleaned and cleaned.count("***") == 2


@real
def test_allow_comment_does_not_disable_masking():
    t = token()
    assert t not in Sanitizer([]).clean(f'token = "{t}" # gitleaks:allow\n')


@real
def test_known_secret_values_are_masked():
    assert Sanitizer(["hunter2x"]).clean("pw=hunter2x") == "pw=***"


@real
def test_empty_secret_values_are_ignored():
    assert Sanitizer(["", None]).clean("plain text") == "plain text"


@real
def test_subject_and_message_of_all_findings_are_cleaned():
    fs = [Finding("c", "k", "info", "s hunter2x", "m"), Finding("c", "k", "info", "s", "m hunter2x")]
    cleaned, withheld = Sanitizer(["hunter2x"]).findings(fs)
    assert not withheld and [(f.subject, f.message) for f in cleaned] == [("s ***", "m"), ("s", "m ***")]


@pytest.mark.parametrize("body", ["exit 1\n", "sleep 30\n", "echo junk; exit 42\n",
                                  "echo '[{\"Secret\":\"absent\"}]'; exit 42\n"])
def test_failing_gitleaks_withholds_the_findings(tmp_path, body):
    sanitizer = Sanitizer([], gitleaks=fake(tmp_path, body), timeout=1)
    cleaned, withheld = sanitizer.findings([Finding("c", "k", "warning", "subject", "message")])
    assert withheld
    assert cleaned == [Finding("c", "k", "warning", "(withheld)", "output withheld: sanitizing failed")]
    with pytest.raises(SanitizeError):
        sanitizer.clean("text")


@real
def test_one_unmaskable_finding_does_not_withhold_the_others():
    hidden = base64.b64encode(f'token = "{token()}"'.encode()).decode()  # gitleaks decodes it
    fs = [Finding("c", "k", "warning", "a", "connection refused"),
          Finding("c", "k", "warning", "b", f"payload {hidden}")]
    cleaned, withheld = Sanitizer([]).findings(fs)
    assert withheld
    assert cleaned[0] == fs[0]
    assert (cleaned[1].subject, cleaned[1].message) == ("(withheld)", "output withheld: sanitizing failed")


@real
def test_a_known_secret_around_a_found_one_is_masked_whole():
    t = token()
    webhook = f'https://hooks.example/x?token="{t}"&id=prefix-and-suffix'
    assert Sanitizer([webhook]).clean(f"url {webhook}") == "url ***"
