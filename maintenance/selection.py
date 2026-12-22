"""Choose related review inputs without executing repository code."""
import ast
import re
from dataclasses import dataclass
from itertools import groupby
from pathlib import PurePosixPath

from maintenance.diffs import HUNK


@dataclass
class Batch:
    others: list


TEST = re.compile(r"(^|/)(__tests__|tests?)/|(^|/)test_[^/]+\.py$|(_test|\.test|\.spec)\.\w+$", re.I)
SENSITIVE = re.compile(
    r"auth|token|password|secret|credential|permission|session|cookie|login|csrf|tls|ssl|verify\s*=|"
    r"requests\.|https?://|socket|subprocess|shell|\.execute\(|\beval\(|\bexec\(|pickle|upload|"
    r"public|private|api[_-]?key|webhook|workflow|deploy|ci/|\$\{\{", re.I)
CONFIG = (".yaml", ".yml", ".toml", ".ini", ".cfg", ".json", ".env", ".tf")
PUBLIC = re.compile(r"^\s*(?:(?:async )?(?:def|class) [^_\s]|export |public |@\w+\.(get|put|post|delete)\()"
                    r"|--[a-z][\w-]+|\b[A-Z][A-Z_]{3,}\b|\b(?:environ|getenv|add_argument)\b")


def edits(hunks):
    for h in hunks:
        width = len(HUNK.match(h.header)[1]) - 1
        for line in h.text.split("\n")[1:-1]:
            if "+" in line[:width] or "-" in line[:width]:
                yield line[width:]


def public_change(path, hunks):
    return (path.lower().endswith(CONFIG) or "dockerfile" in path.lower()
            or any(PUBLIC.search(line) for line in edits(hunks)))


def tree(source):
    try:
        return ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, OverflowError):
        return None


def skip(git, commit, path, hunks, docs, limit, *, production_only=False):
    lower = path.lower()
    if lower.endswith((".min.js", ".min.css", ".map", "_pb2.py", ".generated.ts")):
        return "generated file"
    # production_only is set for the bugs review only; security keeps sensitive tests.
    if TEST.search(path) and (docs or production_only or not SENSITIVE.search(path + "\n" + "\n".join(edits(hunks)))):
        return "test file outside review scope"
    if lower.endswith((".md", ".rst", ".txt")) and not docs:
        if production_only or not SENSITIVE.search("\n".join(edits(hunks))):
            return "text only"
    if lower.endswith(".py") and not git.is_merge(commit):
        parent = git.parent(commit)
        old_size = git.size(parent, path)
        if old_size is not None and old_size <= limit:
            before, after = git.show(parent, path), git.show(commit, path)
            if before is not None and after is not None:
                old, new = tree(before), tree(after)
                if old and new:
                    try:
                        if ast.dump(old) == ast.dump(new):
                            return "unchanged Python syntax"
                    except RecursionError:
                        pass
    return None


def _symbols(path, hunks):
    text = "\n".join(h.text for h in hunks)
    return ({PurePosixPath(path).stem} | set(re.findall(r"\b(?:def|class|function)\s+(\w+)", text)),
            set(re.findall(r"\b[A-Za-z_]\w{2,}\b", text)))


def groups(calls, limit):
    """Bound groups by commit, diff length and number of files. Never mix chunks of a file."""
    for commit, rows in groupby(calls, key=lambda x: x[0]):
        batches = []
        for _, path, hunks, part in rows:
            size = sum(len(h.text) for h in hunks)
            names, uses = _symbols(path, hunks)
            for batch in batches:
                if part or batch["part"] or len(batch["files"]) >= 4 or size + batch["size"] > limit:
                    continue
                if (names & batch["uses"] or uses & batch["names"]
                        or PurePosixPath(path).parent == batch["parent"] and size + batch["size"] <= 6000):
                    break
            else:
                batch = dict(files=[], size=0, names=set(), uses=set(), part=part, parent=PurePosixPath(path).parent)
                batches.append(batch)
            batch["files"].append((path, hunks))
            batch["size"] += size
            batch["names"].update(names)
            batch["uses"].update(uses)
        for batch in batches:
            (path, hunks), *others = batch["files"]
            yield commit, path, hunks, batch["part"], Batch(others)


def source_context(source, path, hunks, limit):
    """Number current source in place. Prefer enclosing functions over unrelated lines."""
    if not source or limit <= 0 or "\x00" in source:
        return {}
    lines = source.split("\n")
    if len(source) <= min(15000, limit):
        return dict(enumerate(lines, 1))
    parsed = tree(source) if path.endswith(".py") else None
    if not parsed:
        return {}
    functions = [n for n in ast.walk(parsed) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    touched = set().union(*(h.new_lines for h in hunks))
    selected = [fn for fn in functions if any(fn.lineno <= n <= fn.end_lineno for n in touched)]
    called = {n.func.id for fn in selected for n in ast.walk(fn)
              if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
    imports = [n for n in parsed.body if isinstance(n, (ast.Import, ast.ImportFrom))]
    helpers = [n for n in parsed.body if n in functions and n.name in called]
    result = {}
    for node in selected + imports + helpers:
        first = min([node.lineno] + [d.lineno for d in getattr(node, "decorator_list", [])])
        block = {i: lines[i-1] for i in range(first, node.end_lineno+1) if i not in result}
        size = sum(len(t) + 1 for t in block.values())
        if size <= limit:
            result.update(block)
            limit -= size
    return dict(sorted(result.items()))


def documented_source(git, commit, hunks, settings):
    """For changed documentation, follow explicit repository-relative source references."""
    from maintenance.diffs import excluded

    text = "\n".join(edits(hunks))
    names = re.findall(r"(?<![\w./-])(?:[\w-]+/)*[\w-]+\.(?:py|js|ts|go|rs|yaml|toml)\b", text)
    for name in list(dict.fromkeys(names))[:5]:
        if excluded(name, settings.get("exclude", [])):
            continue
        size = git.size(commit, name)
        if size and size <= min(settings.get("max_file_bytes", 1000000), settings.get("max_chunk_chars", 40000)):
            source = git.show(commit, name)
            if source and "\x00" not in source:
                return name, source
    return None
