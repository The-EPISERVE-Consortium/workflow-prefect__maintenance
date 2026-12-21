"""Source code and images: secrets in new commits."""
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

from maintenance.findings import Finding
from maintenance.git import Git, GitError, token_env
from maintenance.github import repositories
from maintenance.items import ItemError, loop
from maintenance.registry import check
from maintenance.steps import Budget, Unit, UnitError, walk

ITEM_TIMEOUT = 300
LEAKS = 42  # gitleaks exits 1 also on errors


def _noter(name: str):
    return lambda severity, subject, message: Finding("code", name, severity, subject, message)


def repository_items(ctx, settings, cursor, note, check_repository):
    """The item loop over the repositories, each in a partial clone of its own.

    check_repository(repository, git, upstream_sha, record) yields lines and returns success."""
    found = {r.name: r for r in repositories(ctx.github, settings.get("repositories", {}))}
    token = os.environ.get("GITHUB_TOKEN")

    def check_item(name, record):
        repository = found[name]
        limit = settings.get("item_timeout_seconds", ITEM_TIMEOUT)
        with tempfile.TemporaryDirectory() as tmp:
            try:
                # the check's deadline bounds git; an item may overrun its limit by the unit it is in
                git = Git.clone(repository.url, Path(tmp) / "repo", token_env(token) if token else {},
                                max(ctx.deadline - time.monotonic(), limit))
                upstream = None
                if repository.upstream_url:
                    upstream = git.fetch_upstream(repository.upstream_url, repository.upstream_branch)
                return (yield from check_repository(repository, git, upstream, record))
            except GitError as exc:
                yield note("warning", name, f"not checked: {exc}")
                raise ItemError(str(exc)) from None

    yield from loop(sorted(found), cursor, ctx.deadline, note, check_item)


def _scan(git: Git, sha: str, timeout: int) -> list:
    """gitleaks on what one commit brings in; of a merge only what the merge itself changed."""
    git.patch(sha)  # fails loudly if the contents cannot be fetched
    merge = git.is_merge(sha)
    options = f"-1 --remerge-diff {sha}" if merge else f"-1 {sha}"
    command = ["gitleaks", "git", "--no-banner", "--log-level", "error", "--redact", "--exit-code", str(LEAKS),
               "--report-format", "json", "--report-path", "-", "--log-opts", options, str(git.path)]
    try:
        done = subprocess.run(command, env=git.env, capture_output=True, timeout=timeout)
        if done.returncode == 0 and not done.stderr.strip():
            return []
        if done.returncode != LEAKS:
            raise UnitError(f"gitleaks exit {done.returncode}")
        leaks = json.loads(done.stdout)
        if merge:  # gitleaks keeps git's "b/" in the paths of a remerge diff
            for leak in leaks:
                leak["File"] = leak["File"].removeprefix("b/")
        return leaks
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        raise UnitError(type(exc).__name__) from None


@check("code", "secrets", needs=("items",))
def secrets_check(ctx, settings, cursor):
    note = _noter("secrets")
    limit = settings.get("item_timeout_seconds", ITEM_TIMEOUT)

    def check_repository(repository, git, upstream, record):
        def units(since, step, pin):
            return [Unit(step, n, f"commit {sha[:7]}", sha)
                    for n, sha in enumerate(git.commits(since, step, exclude=pin))]

        def work(unit):
            for leak in _scan(git, unit.payload, limit):
                yield note("critical", f"{repository.name}@{unit.payload[:7]} {leak['File']}:{leak['StartLine']}",
                           f"possible secret ({leak['RuleID']})")

        def at_step_end(since, step, pin):
            if pin and (left_out := git.count(since, step) - len(git.commits(since, step, exclude=pin))):
                yield note("info", repository.name, f"not reviewed: upstream ({left_out} commits)")

        budget = Budget(min(ctx.deadline, time.monotonic() + limit), settings.get("max_commits", 500))
        return (yield from walk(repository.name, git, record, settings, "", units, work, at_step_end, budget,
                                note, upstream=upstream, back=cursor.get("back", 0)))

    yield from repository_items(ctx, settings, cursor, note, check_repository)
