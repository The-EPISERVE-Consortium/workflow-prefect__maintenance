"""Source code and images: secrets in new commits and model reviews of the changes."""
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

from maintenance import llm
from maintenance.diffs import (MAX_CHUNK_CHARS, MAX_FILE_BYTES, excluded, fingerprint, parse, parse_combined,
                               parts)
from maintenance.findings import Finding
from maintenance.git import Git, GitError, token_env
from maintenance.github import repositories
from maintenance.items import ItemError, loop
from maintenance.registry import check
from maintenance.steps import Budget, Unit, UnitError, walk

ITEM_TIMEOUT = 300
SCREEN_TIMEOUT = 60
REASON = 500
LEAKS = 42  # gitleaks exits 1 also on errors


def _noter(name: str):
    return lambda severity, subject, message: Finding("code", name, severity, subject, message)


def _checkout(repository, directory: Path, timeout: float) -> tuple:
    """(partial clone, upstream commit of a fork)."""
    token = os.environ.get("GITHUB_TOKEN")
    git = Git.clone(repository.url, directory, token_env(token) if token else {}, timeout)
    upstream = None
    if repository.upstream_url:
        upstream = git.fetch_upstream(repository.upstream_url, repository.upstream_branch)
    return git, upstream


def repository_items(ctx, settings, cursor, note, check_repository):
    """The item loop over the repositories, each in a partial clone of its own.

    check_repository(repository, git, upstream_sha, record) yields lines and returns success."""
    found = {r.name: r for r in repositories(ctx.github, settings.get("repositories", {}))}

    def check_item(name, record):
        repository = found[name]
        limit = settings.get("item_timeout_seconds", ITEM_TIMEOUT)
        with tempfile.TemporaryDirectory() as tmp:
            try:
                # the check's deadline bounds git; an item may overrun its limit by the unit it is in
                git, upstream = _checkout(repository, Path(tmp) / "repo",
                                          max(ctx.deadline - time.monotonic(), limit))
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


def _changes(git: Git, since: str, step: str, pin: str | None) -> list:
    """(commit, base, its files) of a step: its own diff, in a fork each commit that is not upstream."""
    if not pin:
        base = git.parent(step)
        return [(step, base, parse(git.diff(base, step)))]
    found = []
    for commit in git.commits(since, step, exclude=pin):
        base = git.parent(commit)
        files = parse_combined(git.combined(commit)) if git.is_merge(commit) else parse(git.diff(base, commit))
        found.append((commit, base, files))
    return found


def _cut(git: Git, repository: str, changes: list, settings: dict) -> tuple:
    """(model call payloads in their fixed order, [(reason, path)] of what gets none)."""
    calls, left = [], []
    for commit, base, files in changes:
        for file in sorted(files, key=lambda f: f.path):
            if excluded(file.path, settings.get("exclude", [])):
                left.append(("excluded path", file.path))
            elif (git.size(base if file.deleted else commit, file.path) or 0) > settings.get(
                    "max_file_bytes", MAX_FILE_BYTES):
                left.append(("file too large", file.path))
            elif file.binary:
                left.append(("binary file", file.path))
            else:
                packed, large = parts(file, settings.get("max_chunk_chars", MAX_CHUNK_CHARS))
                left += [("hunk too large", file.path)] * bool(large)
                calls += [(commit, file.path, hunks, f"{n} of {len(packed)}" if len(packed) > 1 else "")
                          for n, hunks in enumerate(packed, 1)]
    return calls, left


def _review(git, repository, name, review, settings, key, step, commit, path, hunks, context_missing, note):
    """One screened model call and what it found on the lines it was given."""
    where = f"{repository}@{commit[:7]} {path}"
    screen_timeout = settings.get("screen_timeout_seconds", SCREEN_TIMEOUT)
    diff = "".join(hunk.text for hunk in hunks)
    if not llm.screen(diff, screen_timeout):
        yield note("info", f"{repository}:{name}", f"not reviewed: possible secret in the change: {where}")
        return
    context = {}
    for file in review.get("context", []):
        text = git.show(step, file)
        if text is None:
            context_missing.add(file)
        elif len(text) > settings.get("max_chunk_chars", MAX_CHUNK_CHARS):
            yield note("info", f"{repository}:{name}",
                       f"context file left out: too large: {repository}@{step[:7]} {file}")
        elif not llm.screen(text, screen_timeout):
            yield note("info", f"{repository}:{name}",
                       f"context file left out: possible secret: {repository}@{step[:7]} {file}")
        else:
            context[file] = text
    messages = llm.prompt(review["question"], [(path, diff)], list(context.items()))
    answer = llm.ask(settings["url"], key, settings["model"], messages,
                     settings.get("item_timeout_seconds", ITEM_TIMEOUT))
    found, dropped = llm.validate(llm.parse_answer(answer), {path: hunks}, context)
    for entry in found:
        reason = " ".join(entry["reason"].split())[:REASON]
        line = entry["line"] if entry["side"] == "file" else f"{entry['side']}{entry['line']}"
        severity, prefix = ("info", "") if entry["severity"] == "low" else ("warning", "worth a look: ")
        yield Finding("code", f"llm_review.{name}", severity,
                      f"{repository}@{commit[:7]} {entry['file']}:{line}", f'{prefix}model says "{reason}"')
    if dropped:
        yield note("info", f"{repository}:{name}",
                   f"{dropped} findings dropped (line not in the change): {where}")


@check("code", "llm_review", needs=("items",))
def llm_review(ctx, settings, cursor):
    note = _noter("review_problems")
    key_env = settings.get("key_env", "ZIB_API_KEY")
    key = os.environ.get(key_env)
    if not key:
        yield note("warning", key_env, f"{key_env} is not set in the flow run")
        return
    found = {r.name: r for r in repositories(ctx.github, settings.get("repositories", {}))}
    reviews = settings.get("reviews", {})
    items = [f"{repository}:{name}" for repository in sorted(found) for name in sorted(reviews)]

    with tempfile.TemporaryDirectory() as tmp:
        clones = {}  # one per repository, shared by its reviews

        def check_item(item, record):
            repository_name, name = item.rsplit(":", 1)
            review = reviews[name]
            try:
                if repository_name not in clones:
                    clones[repository_name] = _checkout(
                        found[repository_name], Path(tmp) / repository_name, ctx.deadline - time.monotonic())
                git, upstream = clones[repository_name]
                missing, left_out = set(), {}

                def units(since, step, pin):
                    calls, left_out[step] = _cut(git, repository_name, _changes(git, since, step, pin), settings)
                    return [Unit(step, n, f"{repository_name}@{commit[:7]} {path} {part}".strip(),
                                 (commit, path, hunks))
                            for n, (commit, path, hunks, part) in enumerate(calls)]

                def work(unit):
                    yield from _review(git, repository_name, name, review, settings, key, unit.step,
                                       *unit.payload, missing, note)

                def at_step_end(since, step, pin):
                    at = f"{repository_name}@{step[:7]}"
                    for reason, path in left_out.get(step, []):
                        yield note("info", item, f"not reviewed: {reason}: {at} {path}")
                    for path in sorted(missing):
                        yield note("info", item, f"context file missing: {path}: {at}")
                    missing.clear()
                    if pin and (count := git.count(since, step) - len(git.commits(since, step, exclude=pin))):
                        yield note("info", item, f"not reviewed: upstream ({count} commits)")

                return (yield from walk(item, git, record, settings, fingerprint(settings, review), units, work,
                                        at_step_end, Budget(ctx.deadline, None), note, upstream=upstream,
                                        back=cursor.get("back", 0)))
            except GitError as exc:
                yield note("warning", item, f"not checked: {exc}")
                raise ItemError(str(exc)) from None

        yield from loop(items, cursor, ctx.deadline, note, check_item)
