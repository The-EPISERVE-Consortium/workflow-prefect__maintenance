import json
import os
import shutil
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from checks import code
from maintenance.findings import Finding, ItemDone, Items, Tested

DIGEST_A, DIGEST_B = "a" * 64, "b" * 64
A, B = f"docker.io/x/app@sha256:{DIGEST_A}", f"ghcr.io/y/other@sha256:{DIGEST_B}"

FAKE = """#!{python}
import json, os, sys
args = sys.argv[1:]
with open("{log}", "a") as log:
    log.write(json.dumps(args) + "\\n")
if "--download-db-only" in args:
    sys.exit(int(os.environ.get("FAKE_DB_FAILS", "0")))
if args[0] == "clean":
    sys.exit(0)
ref = args[-1]
if "other" in ref and os.environ.get("FAKE_OTHER_FAILS"):
    sys.exit(1)
def vuln(number, severity, package):
    return {{"VulnerabilityID": number, "Severity": severity, "PkgName": package,
             "InstalledVersion": "1.0", "FixedVersion": "1.1"}}
found = [vuln("CVE-1", "CRITICAL", "openssl"), vuln("CVE-2", "HIGH", "zlib")] if "app" in ref else []
print(json.dumps({{"Results": [{{"Target": "os", "Vulnerabilities": found}}, {{"Target": "none"}}]}}))
"""


def pod(name, *images, owner="ReplicaSet", init=()):
    return {"metadata": {"name": name, "ownerReferences": [{"kind": owner}]},
            "status": {"containerStatuses": [{"imageID": i} for i in images],
                       "initContainerStatuses": [{"imageID": i} for i in init]}}


class World:
    def __init__(self, tmp_path, monkeypatch, pods, images=()):
        self.log = tmp_path / "trivy.log"
        trivy = tmp_path / "trivy"
        trivy.write_text(FAKE.format(python=sys.executable, log=self.log))
        trivy.chmod(0o755)
        self.settings = {"trivy": str(trivy), "namespaces": ["default"], "flow_images": list(images)}
        self.pods = pods

    def run(self, **settings):
        ctx = SimpleNamespace(deadline=time.monotonic() + 300, k8s=SimpleNamespace(list=lambda path: self.pods))
        return list(code.dependencies(ctx, {**self.settings, **settings}, {"items": {}}))

    def calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()]


def notes(items):
    return [(i.severity, i.subject, i.message) for i in items if isinstance(i, Finding)]


def test_images_of_running_pods_once_per_digest_plus_the_flow_images(tmp_path, monkeypatch):
    pods = [pod("p1", A), pod("p2", f"docker-pullable://{A}"), pod("job", B, owner="Job"),
            pod("bare", f"sha256:{'c' * 64}", init=[A])]
    world = World(tmp_path, monkeypatch, pods, ["ghcr.io/y/flow:latest"])
    items = world.run()
    assert next(i for i in items if isinstance(i, Items)).names == (A, "ghcr.io/y/flow:latest")
    assert ("warning", "default/bare", "image not scanned: digest has no registry") in notes(items)
    assert Tested("Java libraries", "skipped",
                  "not checked (no Java database): Solr, ZooKeeper, Metabase") in items


def test_one_finding_per_image_with_a_fixable_vulnerability(tmp_path, monkeypatch):
    world = World(tmp_path, monkeypatch, [pod("p", A, B)])
    found = [n for n in notes(world.run()) if n[0] != "info"]
    assert found == [("critical", f"docker.io/x/app@sha256:{DIGEST_A[:12]}",
                      "1 critical, 1 high with a fix; every vulnerability is in findings.json")]
    (only,) = [n for n in notes(world.run(ignore=["CVE-1"])) if n[0] != "info"]
    assert only[0] == "warning" and only[2].startswith("0 critical, 1 high")


def test_one_cache_for_database_and_scans_cleaned_after_each_image(tmp_path, monkeypatch):
    monkeypatch.setenv("FAKE_OTHER_FAILS", "1")
    world = World(tmp_path, monkeypatch, [pod("p", B, A)])
    items = world.run()
    assert ("warning", f"ghcr.io/y/other@sha256:{DIGEST_B[:12]}", "image not scanned: trivy exit 1") in notes(items)
    assert [(i.item, i.ok) for i in items if isinstance(i, ItemDone)] == [(A, True), (B, False)]
    calls = world.calls()
    assert "--download-db-only" in calls[0]
    assert [c[0] for c in calls[1:]] == ["image", "clean", "image", "clean"]
    assert len({c[c.index("--cache-dir") + 1] for c in calls}) == 1
    scan = calls[1]
    assert scan[-1] == A and "--skip-db-update" in scan and "**/*.jar" in scan[scan.index("--skip-files") + 1]
    assert ["--severity", "HIGH,CRITICAL"] == scan[scan.index("--severity"):][:2] and "--ignore-unfixed" in scan
    assert "--scan-cache" in calls[2]


def test_a_failing_database_download_fails_the_check(tmp_path, monkeypatch):
    monkeypatch.setenv("FAKE_DB_FAILS", "1")
    world = World(tmp_path, monkeypatch, [pod("p", A)])
    with pytest.raises(RuntimeError):
        world.run()
    assert len(world.calls()) == 1


real_trivy = pytest.mark.skipif(not shutil.which("trivy") and os.environ.get("REQUIRE_TRIVY") != "1",
                                reason="trivy not installed")


@real_trivy
def test_the_pinned_trivy_knows_the_flags(tmp_path):
    help_text = subprocess.run(["trivy", "image", "--help"], capture_output=True, text=True, check=True).stdout
    for flag in [a for a in code.SCAN_FLAGS if a.startswith("--")] + ["--download-db-only", "--cache-dir", "--timeout"]:
        assert flag in help_text, flag
    (tmp_path / "db").mkdir()
    (tmp_path / "db" / "trivy.db").write_text("x")
    subprocess.run(["trivy", "clean", "--scan-cache", "--cache-dir", str(tmp_path)], capture_output=True, check=True)
    assert (tmp_path / "db" / "trivy.db").read_text() == "x"
