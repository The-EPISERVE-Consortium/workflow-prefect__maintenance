"""Plan deterministic documentation units and retain original source coordinates."""
import ast
from bisect import bisect_left
import re
from dataclasses import dataclass
from itertools import groupby

from maintenance import selection
from maintenance.diffs import Hunk, HUNK, MAX_CHUNK_CHARS, MAX_FILE_BYTES


@dataclass(frozen=True)
class Target:
    name: str
    documentation: range
    helpers: dict


def rows(hunk):
    return zip(hunk.text.split("\n")[1:-1], hunk.locations, strict=True)


def changed(hunks):
    for hunk in hunks:
        width = len(HUNK.match(hunk.header)[1]) - 1
        for text, location in rows(hunk):
            if location and ("+" in text[:width] or "-" in text[:width]):
                yield location


def _functions(source, hunks, limit):
    """Expand changed functions to include their docstring and full implementation."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, OverflowError):
        yield "unparseable Python", None, None
        return
    lines = source.split("\n")
    added, removed = set(), {}
    for hunk in hunks:
        match = HUNK.match(hunk.header)
        at = int(match[2])
        for text, loc in rows(hunk):
            if not loc:
                continue
            if loc[0] == "old":
                removed.setdefault(at, []).append((text, loc))
            else:
                at = loc[1] + 1
                if "+" in text[:len(match[1]) - 1]:
                    added.add(loc[1])
    functions = (ast.FunctionDef, ast.AsyncFunctionDef)
    helpers = {f.name: f for f in tree.body if isinstance(f, functions)}
    touched = sorted(added | {n - 1 for n in removed})
    for fn in ast.walk(tree):
        if not isinstance(fn, functions) or not ast.get_docstring(fn, clean=False):
            continue
        start = min([fn.lineno] + [d.lineno for d in fn.decorator_list])
        end = fn.end_lineno
        offset = bisect_left(touched, start)
        if offset == len(touched) or touched[offset] > end:
            continue
        doc = fn.body[0]
        body = []
        for n in range(start, end + 2):
            if n > start:
                body.extend(removed.get(n, []))
            if n <= end:
                body.append((("+" if n in added else " ") + lines[n - 1], ("new", n)))
        old_count = sum(not line.startswith("+") for line, _ in body)
        old_start = start + sum(len(v) for n, v in removed.items() if n <= start) - sum(n < start for n in added)
        header = f"@@ -{old_start},{old_count} +{start},{end-start+1} @@ {fn.name}"
        text = header + "\n" + "".join(line + "\n" for line, _ in body)
        if len(text) > limit:
            yield fn.name, None, None
            continue
        hunk = Hunk(header, text, frozenset(i for _, (side, i) in body if side == "old"),
                    frozenset(range(start, end + 1)), tuple(loc for _, loc in body))
        extra = {}
        remaining = limit - len(text)
        for call in ast.walk(fn):
            if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Name):
                continue
            helper = helpers.get(call.func.id)
            if helper and helper != fn and helper.lineno not in extra:
                block = {i: lines[i-1] for i in range(helper.lineno, helper.end_lineno + 1)}
                size = sum(len(t) + 1 for t in block.values())
                if size <= remaining:
                    extra.update(block)
                    remaining -= size
        yield fn.name, hunk, Target(fn.name, range(doc.lineno, doc.end_lineno + 1), extra)


def plan(git, calls, review, settings, left):
    """Keep docstrings and Markdown in the same checkpoint, with distinct units."""
    if review.get("select"):
        kept = []
        for (commit, path), chunks in groupby(calls, key=lambda x: x[:2]):
            chunks = list(chunks)
            reason = selection.skip(git, commit, path, [h for c in chunks for h in c[2]],
                                    review.get("sections"), settings.get("max_file_bytes", MAX_FILE_BYTES),
                                    production_only=review.get("production_only", False))
            if reason:
                left.append((reason, path))
            else:
                kept.extend(chunks)
        calls = kept
    if review.get("group_changes", review.get("group_security")):
        yield from selection.groups(calls, min(settings.get("max_chunk_chars", MAX_CHUNK_CHARS), 16000))
        return
    for (commit, path), parts in groupby(calls, key=lambda x: x[:2]):
        parts = list(parts)
        if review.get("docstrings") and path.endswith(".py") and not any(
                reason == "hunk too large" and file == path for reason, file in left):
            source = git.show(commit, path)
            if source:
                hunks = [h for _, _, group, _ in parts for h in group]
                for name, hunk, target in _functions(source, hunks, settings.get("max_chunk_chars", MAX_CHUNK_CHARS)):
                    if target:
                        yield commit, path, [hunk], name, target
                    else:
                        left.append(("cannot extract complete function", f"{path} {name}"))
        for sha, file, group, part in parts:
            yield sha, file, group, part, None


def sections(text, path, hunks, selective=False):
    """Match distinctive identifiers on changed lines. Preserve broad coverage on weak matches."""
    lines = text.splitlines()
    offsets = [0] + [i for i, line in enumerate(lines) if i and re.match(r"^#{1,6}\s", line)] + [len(lines)]
    tokens = {path.lower(), path.rsplit("/", 1)[-1].lower()}
    tokens.discard("")
    for line in (line for h in hunks for line, _ in rows(h) if line.startswith(("+", "-"))):
        tokens.update(re.findall(r"(?:def |class |function )([a-zA-Z_]\w+)", line.lower()))
        tokens.update(re.findall(r"""["']([a-z][a-z0-9.-]{3,})["']\s*:""", line.lower()))
    for hunk in hunks:
        for line, _ in rows(hunk):
            if line.startswith(("+", "-")):
                tokens.update(t.lower() for t in re.findall(r"--[\w-]+|[A-Za-z_]\w*", line)
                              if len(t) >= 4 and ("_" in t or t.startswith("--") or t.isupper()
                                                  or any(c.isupper() for c in t[1:])))
    selected = {}
    for start, end in zip(offsets, offsets[1:]):
        block = "\n".join(lines[start:end]).lower()
        if tokens.intersection(re.findall(r"--[\w-]+|[\w./-]+|\w+", block)) or path.lower() in block:
            selected.update((n + 1, lines[n]) for n in range(start, end))
    if selected or (selective and not selection.public_change(path, hunks)):
        return selected
    return dict(enumerate(lines, 1))


def links(calls):
    """Index changed definitions so a caller can include one directly related hunk."""
    definitions = {}
    for commit, path, hunks, _ in calls:
        if path.endswith(".py"):
            for hunk in hunks:
                for name in re.findall(r"(?:^|\s)def (\w+)\(", hunk.text.replace("\n+", "\n")):
                    key = (commit, name)
                    definitions[key] = None if key in definitions else (path, hunk)
    return definitions


def support(index, commit, path, diff, limit):
    for name in re.findall(r"\b(\w+)\(", diff):
        related = index.get((commit, name))
        if related and related[0] != path and len(related[1].text) <= limit:
            file, hunk = related
            block = {loc[1]: text[len(HUNK.match(hunk.header)[1])-1:] for text, loc in rows(hunk)
                     if loc and loc[0] == "new"}
            if block:
                return file, hunk.text, block
    return None


def validate(entries, refs, path, hunks, review, target, require, others=()):
    """Check that the reported claim and the change cited as evidence were both sent."""
    changes = {(path, side, n) for side, n in changed(hunks)}
    for file, group in others:
        changes.update((file, side, n) for side, n in changed(group))
    accepted = []
    for entry in entries:
        citation = entry["file"], entry["side"], entry["line"]
        if require:
            evidence = entry.get("evidence")
            if not isinstance(evidence, str) or refs.get(evidence) not in changes or not entry["reason"].strip():
                continue
            if target:
                if citation[1] != "new" or citation[2] not in target.documentation:
                    continue
            elif review.get("sections"):
                if citation[0] not in review["context"] or citation[1] != "file":
                    continue
            elif citation not in changes:
                continue
            entry["location"] = refs[evidence]
        accepted.append(entry)
    return accepted
