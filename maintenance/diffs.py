"""Git diffs as files and hunks, and what decides how a step is cut into review units."""
import json
import re
from dataclasses import dataclass, field
from fnmatch import fnmatch
from hashlib import sha1
from pathlib import PurePosixPath

MAX_FILE_BYTES, MAX_CHUNK_CHARS = 1_000_000, 40_000
HUNK = re.compile(r"^(@{2,})(?: -\d+(?:,\d+)?)+ \+(\d+)(?:,\d+)? @{2,}")
OLD = re.compile(r" -(\d+)")


@dataclass(frozen=True)
class Hunk:
    header: str
    text: str  # header and body, as screened before adding references
    old_lines: frozenset  # removed and context lines, old numbering
    new_lines: frozenset  # added and context lines, new numbering
    locations: tuple  # one citation per body line, None for non-citable lines


@dataclass
class FileDiff:
    path: str
    deleted: bool = False
    binary: bool = False
    hunks: list = field(default_factory=list)


def _path(first: str) -> str:
    """From "diff --git a/p b/p" (no renames) or "diff --cc p"."""
    kind, rest = first.split(" ", 2)[1:]
    if kind != "--git":
        return rest.strip('"')
    rest = rest.replace('"', "")
    return rest[2:2 + (len(rest) - 5) // 2]


def _hunk(lines: list) -> Hunk:
    match = HUNK.match(lines[0])
    parents, new = len(match[1]) - 1, int(match[2])
    old = int(OLD.search(lines[0])[1])
    old_lines, new_lines = set(), set()
    locations = []
    for line in lines[1:]:
        locations.append(None)
        marks = line[:parents]
        if marks.startswith("\\"):
            continue
        if "-" not in marks:
            locations[-1] = ("new", new)
            new_lines.add(new)
            new += 1
        if parents == 1 and marks != "+":
            if marks == "-":
                locations[-1] = ("old", old)
            old_lines.add(old)
            old += 1
    return Hunk(lines[0], "".join(f"{line}\n" for line in lines), frozenset(old_lines), frozenset(new_lines),
                tuple(locations))


def parse(text: str) -> list:
    files, hunk = [], []

    def close():
        if hunk:
            files[-1].hunks.append(_hunk(hunk))
            hunk.clear()

    for line in text.split("\n"):
        if line.startswith("diff --"):
            close()
            files.append(FileDiff(_path(line)))
        elif line.startswith("@@"):
            close()
            hunk.append(line)
        elif hunk:
            if line:
                hunk.append(line)
        elif not files:
            continue
        elif line.startswith("deleted file mode"):
            files[-1].deleted = True
        elif line.startswith(("Binary files ", "GIT binary patch")):
            files[-1].binary = True
    close()
    return files


def parse_combined(text: str) -> list:
    """A merge's own changes (--cc): only lines of the result file can be cited."""
    return parse(text)


def parts(file: FileDiff, max_chars: int) -> tuple:
    """(hunks packed in order into parts of at most max_chars, hunks that alone exceed it)."""
    packed, large, size = [], [], 0
    for hunk in file.hunks:
        if len(hunk.text) > max_chars:
            large.append(hunk)
            continue
        if not packed or size + len(hunk.text) > max_chars:
            packed.append([])
            size = 0
        packed[-1].append(hunk)
        size += len(hunk.text)
    return packed, large


def excluded(path: str, patterns: list) -> bool:
    name = PurePosixPath(path).name
    return any(fnmatch(path, pattern) or fnmatch(name, pattern) for pattern in patterns)


def fingerprint(settings: dict, review: dict) -> str:
    shaping = [settings.get("max_file_bytes", MAX_FILE_BYTES), settings.get("max_chunk_chars", MAX_CHUNK_CHARS),
               settings.get("exclude", []), review["question"], review.get("context", []), review.get("docstrings"),
               review.get("sections"), review.get("select"), review.get("group_changes", review.get("group_security"))]
    if review.get("production_only"):
        shaping.append("production_only")
    return sha1(json.dumps(shaping).encode()).hexdigest()[:8]
