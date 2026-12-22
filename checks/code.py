"""Source code and images: secrets in new commits, model reviews of the changes, image vulnerabilities."""
import json
import os
import re
from dataclasses import replace
import subprocess
import tempfile
import time
from pathlib import Path

from maintenance import llm, selection, streaming, verification
from maintenance import review as reviews
from maintenance.diffs import (MAX_CHUNK_CHARS, MAX_FILE_BYTES, excluded, fingerprint, parse, parse_combined,
                               parts)
from maintenance.findings import SEVERITIES, Examined, Finding, Tested
from maintenance.git import Git, GitError, token_env
from maintenance.github import repositories
from maintenance.items import PARTIAL, ItemError, loop
from maintenance.registry import check
from maintenance.steps import Budget, Unit, UnitError, walk

ITEM_TIMEOUT = 300
SCREEN_TIMEOUT = 60
REASON = 500
NAMESPACES = ["default", "ckan", "openproject"]
JAVA = ("Java libraries", "not checked (no Java database): Solr, ZooKeeper, Metabase")
DETAILS = 1000  # vulnerabilities of one image that go into findings.json
# without the Java database a Java archive would stop the scan, so archives are skipped
SCAN_FLAGS = ["--skip-db-update", "--skip-java-db-update", "--skip-files", "**/*.jar,**/*.war,**/*.ear,**/*.par",
              "--scanners", "vuln", "--severity", "HIGH,CRITICAL", "--ignore-unfixed", "--platform", "linux/amd64",
              "--image-src", "remote", "--format", "json", "--quiet"]
LEAKS = 42  # gitleaks exits 1 also on errors


def _noter(name: str):
    return lambda severity, subject, message: Finding("code", name, severity, subject, message)


def _listed(item: str, lines, done):
    """Passes an item's lines on and lists it as tested: ok, or the worst severity it found.
    done() says afterwards what was done."""
    worst = "ok"
    try:
        while True:
            try:
                line = next(lines)
            except StopIteration as end:
                yield Tested(item, worst, done() + (", partly checked" if end.value == PARTIAL else ""))
                return end.value
            if isinstance(line, Finding) and line.severity != "info":
                worst = min(worst, line.severity, key=(*SEVERITIES, "ok").index)
            yield line
    except (ItemError, GitError):
        yield Tested(item, "warning", "not checked")
        raise


def _stop_at(ctx, worst: float) -> float:
    """After this time nothing new is started, so that what runs can finish before the check's limit.
    At least half of the time there is stays usable."""
    return ctx.deadline - min(worst, max(ctx.deadline - time.monotonic(), 0) / 2)


def _quoted(text: str) -> str:
    """One line of model text in which a mail program finds no link."""
    text = " ".join(text.split())[:REASON].replace("://", "[:]//")
    return re.sub(r"(?i)\bwww\.", "www[.]", text)


def _checkout(repository, directory: Path, timeout: float) -> tuple:
    """(partial clone, upstream commit of a fork)."""
    token = os.environ.get("GITHUB_TOKEN")
    git = Git.clone(repository.url, directory, token_env(token) if token else {}, timeout)
    upstream = None
    if repository.upstream_url:
        upstream = git.fetch_upstream(repository.upstream_url, repository.upstream_branch)
    return git, upstream


def repository_items(ctx, settings, cursor, note, stop, check_repository, units, what):
    """The item loop over the repositories, each in a partial clone of its own.

    check_repository(repository, git, upstream_sha, record) yields lines and returns success."""
    found = {r.name: r for r in repositories(ctx.github, settings.get("repositories", {}))}

    def check_item(name, record):
        first = not ((record or {}).get("state") or {}).get("checkpoint") and not cursor.get("back")
        before = units[0]

        def done():
            return "first run: checkpoint set" if first else f"{units[0] - before} {what}"

        return (yield from _listed(name, check_one(name, record), done))

    def check_one(name, record):
        repository = found[name]
        limit = settings.get("item_timeout_seconds", ITEM_TIMEOUT)
        with tempfile.TemporaryDirectory() as tmp:
            try:
                git, upstream = _checkout(repository, Path(tmp) / "repo",
                                          min(ctx.deadline - time.monotonic(), limit))
                return (yield from check_repository(repository, git, upstream, record))
            except GitError as exc:
                yield note("warning", name, f"not checked: {exc}")
                raise ItemError(str(exc)) from None

    yield from loop(sorted(found), cursor, stop, note, check_item)
    yield Examined(f"{len(found)} repositories, {units[0]} {what}")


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
    stop = _stop_at(ctx, limit)
    scanned = [0]

    def check_repository(repository, git, upstream, record):
        def units(since, step, pin):
            return [Unit(step, n, f"commit {sha[:7]}", sha)
                    for n, sha in enumerate(git.commits(since, step, exclude=pin))]

        def work(unit):
            scanned[0] += 1
            for leak in _scan(git, unit.payload, limit):
                yield note("critical", f"{repository.name}@{unit.payload[:7]} {leak['File']}:{leak['StartLine']}",
                           f"possible secret ({leak['RuleID']})")

        def at_step_end(since, step, pin):
            if pin and (left_out := git.count(since, step) - len(git.commits(since, step, exclude=pin))):
                yield note("info", repository.name, f"not reviewed: upstream ({left_out} commits)")

        budget = Budget(min(stop, time.monotonic() + limit), settings.get("max_commits", 500))
        git.deadline = budget.deadline + limit  # git may run past the budget only by the commit it is on
        return (yield from walk(repository.name, git, record, settings, "", units, work, at_step_end, budget,
                                note, upstream=upstream, back=cursor.get("back", 0)))

    yield from repository_items(ctx, settings, cursor, note, stop, check_repository, scanned,
                                "commits scanned")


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


def _review(git, repository, name, review, settings, key, step, commit, path, hunks, context_missing, note, calls,
            target=None, deadline=None, seen=None, links=None, cache=None):
    """Run one review unit, screening every input before the initial call and any retries."""
    screen_timeout = settings.get("screen_timeout_seconds", SCREEN_TIMEOUT)
    grouped = isinstance(target, selection.Batch)
    groups = [(path, hunks)]
    if grouped:
        groups.extend(target.others)
        target = None
    screened = []
    for file, group in groups:
        if llm.screen("".join(h.text for h in group), screen_timeout):
            screened.append((file, group))
        else:
            yield note("info", f"{repository}:{name}",
                       f"not reviewed: possible secret in the change: {repository}@{commit[:7]} {file}")
    if not screened:
        return
    (path, hunks), *others = screened
    where = f"{repository}@{commit[:7]} {path}"
    diff = "".join(h.text for h in hunks)
    context = {}
    for file in ([] if target else review.get("context", [])):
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
    question = review["question"]
    optional = {}
    if grouped:
        limit = settings.get("max_chunk_chars", MAX_CHUNK_CHARS)
        for file, group in screened:
            source = git.show(commit, file)
            block = selection.source_context(source, file, group, limit // len(screened))
            if block and llm.screen("\n".join(block.values()), screen_timeout):
                optional[file] = block
    if target:
        question = f"{review['docstrings']} Function: {target.name}."
        if target.helpers and llm.screen("\n".join(target.helpers.values()), screen_timeout):
            optional[path] = target.helpers
    elif review.get("sections"):
        if not context:
            return
        if review.get("select") and path in review["context"]:
            related = selection.documented_source(git, commit, hunks, settings)
            if not related or not llm.screen(related[1], screen_timeout):
                yield note("info", f"{repository}:{name}", f"skipped: no screened source reference: {where}")
                return
            context = {file: value for file, value in context.items() if file == path}
            if not context:
                return
            context[related[0]] = related[1]
            question += " Check the changed Markdown claim against the supplied source. Cite the changed claim as evidence."
        else:
            context = {file: reviews.sections(text, path, hunks, review.get("select"))
                       for file, text in context.items()}
            context = {k: v for k, v in context.items() if v}
            if not context:
                yield note("info", f"{repository}:{name}", f"skipped: no matching documentation: {where}")
                return
    if links and not optional:
        related = reviews.support(links, commit, path, diff, settings.get("max_chunk_chars", MAX_CHUNK_CHARS) - len(diff))
        if related and related[0] not in context and llm.screen(related[1], screen_timeout):
            optional[related[0]] = related[2]
    require = settings.get("require_evidence", False)
    options = {k: settings[k] for k in ("temperature", "stream", "repeat_words") if k in settings}
    timeout = settings.get("model_timeout_seconds", llm.MODEL_TIMEOUT)
    effort = settings.get("reasoning_effort")
    messages, references = llm.prompt(question, path, hunks, context | optional, require, others)

    def ask(mode, request=None):
        verifying = request is not None
        request = request or messages
        cache_id = verification.cache_key(settings["model"], request, [settings["url"], mode, options,
                                          settings.get("max_tokens", llm.MAX_TOKENS)])
        if cache is not None and cache_id in cache:
            return cache[cache_id]
        remaining = timeout if deadline is None else min(timeout, int(deadline - time.monotonic()))
        if remaining <= 0:
            raise UnitError("review time budget exhausted")
        calls[0] += 1
        kwargs = dict(options, verifying=True) if verifying else options
        answer = llm.ask(settings["url"], key, settings["model"], request, remaining,
                         settings.get("max_tokens", llm.MAX_TOKENS), mode, **kwargs)
        if cache is not None and len(answer) < 64000:
            try:
                if verifying:
                    verification.verdicts(answer, len(accepted))
                else:
                    llm.parse_answer(answer)
            except UnitError:
                return answer
            if len(cache) >= 512:
                cache.pop(next(iter(cache)))
            cache[cache_id] = answer
        return answer

    without = []
    recoverable = (llm.ReadTimeout, llm.CutOff, llm.ReasoningOnly, streaming.Repetition)
    try:
        try:
            answer = ask(effort)
        except recoverable:
            # Keep all required evidence and drop optional support on a second reasoning pass.
            if not optional or effort == "none" or (deadline and deadline - time.monotonic() < 2 * timeout):
                raise
            messages, references = llm.prompt(question, path, hunks, context, require, others)
            answer = ask(effort)
    except recoverable as exc:
        if effort == "none":
            raise
        cause = "was cut off"
        if isinstance(exc, llm.ReadTimeout):
            cause = "timed out"
        elif isinstance(exc, llm.ReasoningOnly):
            cause = "contained only reasoning"
        elif isinstance(exc, streaming.Repetition):
            cause = "repeated itself"
        answer = ask("none")
        without = [{"without_thinking": True}]
        yield replace(note("info", f"{repository}:{name}",
                           f"reviewed without thinking, the answer with thinking {cause}: {where}"),
                      details=without)
    found, dropped = llm.validate(llm.parse_answer(answer), references)
    accepted = reviews.validate(found, references, path, hunks, review, target, require, others)
    dropped += len(found) - len(accepted)
    if accepted and settings.get("verify_findings"):
        try:
            verdicts = verification.verify(accepted, messages, ask, screen_timeout)
        except UnitError as exc:
            yield note("warning", f"{repository}:{name}", f"verification unavailable ({exc}): {where}")
            verdicts = [("uncertain", "Verification unavailable")] * len(accepted)
        retained = []
        confirmed_only = review.get("confirmed_only", review.get("sections", False))
        for entry, (status, explanation) in zip(accepted, verdicts, strict=True):
            if status == "unsupported" or (status == "uncertain" and confirmed_only):
                continue
            entry["verdict"] = {"verification": status, "explanation": _quoted(explanation)}
            retained.append(entry)
        if len(accepted) != len(retained):
            yield note("info", f"{repository}:{name}",
                       f"{len(accepted)-len(retained)} unconfirmed candidates suppressed: {where}")
        accepted = retained
    for entry in accepted:
        identity = (commit, entry["file"], entry["side"], entry["line"], entry.get("location"), entry["reason"])
        if seen is not None:
            if identity in seen:
                continue
            seen.add(identity)
        details = without
        if "location" in entry:
            file, side, number = entry["location"]
            details = without + [{"evidence": {"file": file, "side": side, "line": number}}]
        if "verdict" in entry:
            details = details + [entry["verdict"]]
        reason = _quoted(entry["reason"])
        line = entry["line"] if entry["side"] == "file" else f"{entry['side']}{entry['line']}"
        severity, prefix = ("info", "") if entry["severity"] == "low" else ("warning", "worth a look: ")
        said = f"reviewed without thinking: model says" if without else "model says"
        if entry.get("verdict", {}).get("verification") == "uncertain":
            prefix = "unverified: "
        yield Finding("code", f"llm_review.{name}", severity,
                      f"{repository}@{commit[:7]} {entry['file']}:{line}", f'{prefix}{said} "{reason}"', details)
    if dropped:
        issue = "invalid citation or evidence" if require else "line not in the change"
        yield note("info", f"{repository}:{name}", f"{dropped} findings dropped ({issue}): {where}")


@check("code", "llm_review", needs=("items",))
def llm_review(ctx, settings, cursor):
    note = _noter("review_problems")
    key_env = settings.get("key_env", "ZIB_API_KEY")
    key = os.environ.get(key_env)
    if not key:
        yield note("warning", key_env, f"{key_env} is not set in the flow run")
        return
    found = {r.name: r for r in repositories(ctx.github, settings.get("repositories", {}))}
    configured = {name: spec for name, spec in settings.get("reviews", {}).items() if spec.get("enabled", True)}
    items = [f"{repository}:{name}" for repository in sorted(found) for name in sorted(configured)]
    attempts = 1 if settings.get("reasoning_effort") == "none" else 2
    files = max((1 + len(review.get("context", [])) + bool(review.get("sections"))
                 for review in configured.values()), default=1)
    stop = _stop_at(ctx, attempts * settings.get("model_timeout_seconds", llm.MODEL_TIMEOUT)
                    + files * settings.get("screen_timeout_seconds", SCREEN_TIMEOUT))

    with tempfile.TemporaryDirectory() as tmp:
        clones = {}  # one per repository, shared by its reviews
        calls = [0]
        cache = {} if settings.get("cache_reviews") else None

        def check_item(item, record):
            first = not ((record or {}).get("state") or {}).get("checkpoint") and not cursor.get("back")
            before = calls[0]

            def done():
                return "first run: checkpoint set" if first else f"{calls[0] - before} model calls"

            return (yield from _listed(item, check_review(item, record), done))

        def check_review(item, record):
            repository_name, name = item.rsplit(":", 1)
            review = configured[name]
            try:
                if repository_name not in clones:
                    try:
                        clones[repository_name] = _checkout(
                            found[repository_name], Path(tmp) / repository_name, ctx.deadline - time.monotonic())
                    except GitError as exc:
                        clones[repository_name] = exc  # the other reviews fail the same way
                if isinstance(clones[repository_name], GitError):
                    raise GitError(str(clones[repository_name]))
                git, upstream = clones[repository_name]
                missing, left_out, seen, links = set(), {}, set(), {}

                def units(since, step, pin):
                    calls, left_out[step] = _cut(git, repository_name, _changes(git, since, step, pin), settings)
                    links.clear()
                    if review.get("sections"):
                        links.update(reviews.links(calls))
                    planned = reviews.plan(git, calls, review, settings, left_out[step])
                    return [Unit(step, n, f"{repository_name}@{commit[:7]} {path} {part}".strip(),
                                 (commit, path, hunks, target))
                            for n, (commit, path, hunks, part, target) in enumerate(planned)]

                def work(unit):
                    yield from _review(git, repository_name, name, review, settings, key, unit.step,
                                       *unit.payload[:3], missing, note, calls, unit.payload[3],
                                       ctx.deadline - 2, seen, links, cache)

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
                                        at_step_end, Budget(stop, None), note, upstream=upstream,
                                        back=cursor.get("back", 0)))
            except GitError as exc:
                yield note("warning", item, f"not checked: {exc}")
                raise ItemError(str(exc)) from None

        yield from loop(items, cursor, stop, note, check_item)
        yield Examined(f"{len(items)} reviews, {calls[0]} model calls")


def _running_images(ctx, namespaces: list) -> tuple:
    """(image references of the long-running pods, one per digest; containers whose digest names no registry)."""
    images, bare = {}, set()
    for namespace in namespaces:
        for pod in ctx.k8s.list(f"/api/v1/namespaces/{namespace}/pods"):
            if any(o["kind"] == "Job" for o in pod["metadata"].get("ownerReferences", [])):
                continue  # flow runs: their images are listed in the config
            status = pod.get("status", {})
            for container in status.get("containerStatuses", []) + status.get("initContainerStatuses", []):
                image = container.get("imageID", "").removeprefix("docker-pullable://")
                if "@sha256:" in image:
                    images.setdefault(image.split("@", 1)[1], image)
                elif image:
                    bare.add(f"{namespace}/{pod['metadata']['name']}")
    return sorted(images.values()), sorted(bare)


def _short(image: str) -> str:
    name, _, digest = image.partition("@sha256:")
    return f"{name}@sha256:{digest[:12]}" if digest else image


def _vulnerabilities(report: dict, ignored: list) -> list:
    """What Trivy found, critical first, each once: severity, id, package, installed, fixed, target and
    the advisory."""
    found = {(v["Severity"], v["VulnerabilityID"], v["PkgName"], v.get("InstalledVersion", ""),
              v.get("FixedVersion", ""), result.get("Target", ""), v.get("PrimaryURL", ""))
             for result in report.get("Results", []) for v in result.get("Vulnerabilities") or []
             if v["VulnerabilityID"] not in ignored}
    return [dict(zip(("severity", "id", "package", "installed", "fixed", "target", "advisory"), v))
            for v in sorted(found, key=lambda v: (v[0] != "CRITICAL", v[1], v[2], v[5]))]


@check("code", "dependencies", needs=("items",))
def dependencies(ctx, settings, cursor):
    note = _noter("dependencies")
    trivy = settings.get("trivy", "trivy")
    limit = settings.get("item_timeout_seconds", ITEM_TIMEOUT)
    images, bare = _running_images(ctx, settings.get("namespaces", NAMESPACES))
    images += [image for image in settings.get("flow_images", []) if image not in images]
    for container in bare:
        yield note("warning", container, "image not scanned: digest has no registry")
    yield Tested(JAVA[0], "skipped", JAVA[1])

    with tempfile.TemporaryDirectory() as tmp:
        cache = ["--cache-dir", f"{tmp}/cache"]
        env = {**os.environ, "TMPDIR": tmp}  # what a pull leaves behind goes with the directory

        def run(*args, timeout):
            return subprocess.run([trivy, *args], env=env, capture_output=True, timeout=timeout)

        if run("image", "--download-db-only", "--quiet", *cache, timeout=900).returncode:
            raise RuntimeError("vulnerability database not downloaded")

        def scan(image):
            try:
                done = run("image", *SCAN_FLAGS, "--timeout", f"{limit}s", *cache, image, timeout=limit + 30)
                if done.returncode:
                    raise ItemError(f"trivy exit {done.returncode}")
                return json.loads(done.stdout)
            except subprocess.TimeoutExpired:
                raise ItemError("timeout") from None
            except ValueError:
                raise ItemError("unreadable report") from None
            finally:
                run("clean", "--scan-cache", *cache, timeout=120)

        def check_item(image, record):
            yield from ()
            try:
                found = _vulnerabilities(scan(image), settings.get("ignore") or [])
            except ItemError as exc:
                yield note("warning", _short(image), f"image not scanned: {exc}")
                yield Tested(_short(image), "warning", "not scanned")
                raise
            if not found:
                yield Tested(_short(image))
                return
            critical = sum(v["severity"] == "CRITICAL" for v in found)
            severity = "critical" if critical else "warning"
            omitted = max(len(found) - DETAILS, 0)
            details = found[:DETAILS] + ([{"id": "…", "omitted": omitted}] if omitted else [])
            more = f", {omitted} not listed" if omitted else ""
            message = (f"{critical} critical, {len(found) - critical} high with a fix; "
                       f"every vulnerability is in findings.json{more}")
            yield replace(note(severity, _short(image), message), details=details)
            yield Tested(_short(image), severity, f"{critical} critical, {len(found) - critical} high")

        yield from loop(images, cursor, _stop_at(ctx, limit + 150), note, check_item)  # scan and clean
        yield Examined(f"{len(images)} images")
