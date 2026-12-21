import secrets
import string
import time
from types import SimpleNamespace

import pytest

from checks import code
from maintenance.cursors import item_mark
from maintenance.findings import Finding, ItemDone, Progress
from maintenance.github import Repository, repositories
from tests.gitrepo import Repo
from tests.test_sanitize import real as needs_gitleaks


def token():
    return "ghp_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))


class World:
    def __init__(self, tmp_path, monkeypatch, upstream=None):
        self.repo = Repo(tmp_path / "src", empty=bool(upstream))
        if upstream:
            self.repo.git("pull", "-q", upstream.url, "main")
        self.start = self.repo.head()
        self.upstream = upstream
        monkeypatch.setattr(code, "repositories", lambda client, settings: [Repository(
            "repo", self.repo.url, upstream and upstream.url, upstream and "main")])

    def run(self, checkpoint=None):
        state = {"checkpoint": checkpoint or self.start, "step": None, "upstream": None, "fingerprint": "",
                 "position": 0}
        cursor = {"items": {item_mark("repo"): {"item": "repo", "state": state, "failed_at": None,
                                                "failures": 0}}}
        ctx = SimpleNamespace(github=None, deadline=time.monotonic() + 120)
        return list(code.secrets_check(ctx, {}, cursor))


def found(items):
    return [i for i in items if isinstance(i, Finding) and i.severity == "critical"]


def done(items):
    return [i for i in items if isinstance(i, ItemDone)][0]


@needs_gitleaks
def test_a_secret_added_and_removed_in_a_merged_branch_is_found_once(tmp_path, monkeypatch):
    world = World(tmp_path, monkeypatch)
    secret = token()
    world.repo.checkout("side", new=True)
    bad = world.repo.commit({"a.py": f'token = "{secret}"\n'})
    world.repo.commit({"a.py": "token = None\n"})
    world.repo.checkout("main")
    world.repo.commit({"other": "1\n"})
    world.repo.merge("side")
    items = world.run()
    assert [(f.subject, f.category, f.check) for f in found(items)] == [(f"repo@{bad[:7]} a.py:1", "code", "secrets")]
    assert found(items)[0].message.startswith("possible secret (")
    assert secret not in repr(items) and done(items).ok


@needs_gitleaks
def test_a_secret_added_by_the_merge_itself_is_found(tmp_path, monkeypatch):
    world = World(tmp_path, monkeypatch)
    world.repo.commit({"f": "one\ntwo\n"})
    world.repo.checkout("side", new=True)
    world.repo.commit({"f": "one\nside\n"})
    world.repo.checkout("main")
    world.repo.commit({"f": "one\nmain\n"})
    secret = token()
    merged = world.repo.merge("side", {"f": f'one\nkey = "{secret}"\n'})
    items = world.run()
    assert [f.subject for f in found(items)] == [f"repo@{merged[:7]} f:2"] and secret not in repr(items)


@needs_gitleaks
def test_upstream_commits_of_a_fork_are_not_scanned(tmp_path, monkeypatch):
    upstream = Repo(tmp_path / "upstream")
    world = World(tmp_path, monkeypatch, upstream)
    world.repo.commit({"mine": "1\n"})
    upstream.commit({"theirs.py": f'token = "{token()}"\n'})
    world.repo.git("fetch", "-q", upstream.url, "main")
    world.repo.merge("FETCH_HEAD")
    items = world.run()
    assert not found(items)
    assert [i.message for i in items if isinstance(i, Finding)] == ["not reviewed: upstream (1 commits)"]


def test_a_clone_failure_is_a_warning_without_the_token(tmp_path, monkeypatch):
    secret = token()
    monkeypatch.setenv("GITHUB_TOKEN", secret)
    monkeypatch.setattr(code, "repositories", lambda client, settings: [Repository(
        "gone", f"file://{tmp_path}/gone", None, None)])
    ctx = SimpleNamespace(github=None, deadline=time.monotonic() + 60)
    items = list(code.secrets_check(ctx, {}, {"items": {}}))
    assert done(items) == ItemDone("gone", False, "git clone failed (128)")
    assert [i.severity for i in items if isinstance(i, Finding)] == ["warning"]
    assert secret not in repr(items) and not any(isinstance(i, Progress) for i in items)


def test_default_repositories_are_public_and_not_forks_plus_the_named_ones():
    def repo(name, **kwargs):
        return {"name": name, "fork": False, "archived": False, **kwargs}

    class GitHub:
        def get(self, path, **params):
            assert path == "/orgs/The-EPISERVE-Consortium/repos" and params["type"] == "public"
            pages = {1: [repo("a"), repo("f", fork=True), repo("old", archived=True)] + [repo(f"r{n:02d}") for n in range(97)],
                     2: [repo("b")]}
            return pages.get(params["page"], [])

    settings = {"extra": ["private"], "forks": {"f": {"upstream": "https://example.org/u.git", "branch": "master"}}}
    found_ = repositories(GitHub(), settings)
    assert [r.name for r in found_][:4] == ["a", "b", "f", "private"] and len(found_) == 101
    fork = found_[2]
    assert (fork.url, fork.upstream_url, fork.upstream_branch) == (
        "https://github.com/The-EPISERVE-Consortium/f.git", "https://example.org/u.git", "master")
