"""Runs checks in process groups of their own, with a time limit each."""
import json
import os
import signal
import subprocess
import sys
import threading
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from maintenance.findings import Finding, Tested

ROOT = Path(__file__).resolve().parents[1]
MAX_STDOUT = 8 * 1024 * 1024
MAX_STDERR = 256 * 1024
GRACE = 10


@dataclass
class CheckResult:
    key: str
    status: str = "error"  # ok, error or timeout
    complete: bool = False
    findings: list = field(default_factory=list)
    output: str = ""  # stderr of the check, never released unsanitized
    error_type: str | None = None
    cursor: dict | None = None
    examined: str | None = None
    tested: list = field(default_factory=list)


def _kill(proc, sig):
    try:
        os.killpg(proc.pid, sig)
    except ProcessLookupError:
        pass


def _run(key: str, limit: float, request: dict) -> CheckResult:
    result = CheckResult(key)
    proc = subprocess.Popen(
        [sys.executable, "-m", "maintenance.child", key], cwd=ROOT, start_new_session=True,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    lines, tail = [], deque()
    too_large = threading.Event()

    def read_stdout():
        size = 0
        while line := proc.stdout.readline(MAX_STDOUT + 1):
            size += len(line)
            if size > MAX_STDOUT:
                too_large.set()
                _kill(proc, signal.SIGKILL)
                return
            lines.append(line)

    def read_stderr():
        size = 0
        while chunk := proc.stderr.read1(65536):
            tail.append(chunk)
            size += len(chunk)
            while size - len(tail[0]) >= MAX_STDERR:
                size -= len(tail.popleft())

    readers = [threading.Thread(target=f, daemon=True) for f in (read_stdout, read_stderr)]
    for reader in readers:
        reader.start()
    try:
        proc.stdin.write(json.dumps(request).encode())
        proc.stdin.close()
    except BrokenPipeError:
        pass
    timed_out = False
    try:
        proc.wait(limit)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill(proc, signal.SIGTERM)
        try:
            proc.wait(GRACE)
        except subprocess.TimeoutExpired:
            pass
    _kill(proc, signal.SIGKILL)  # whatever the check started, also after a normal end
    proc.wait()
    for reader in readers:
        reader.join(GRACE)

    result.output = b"".join(tail)[-MAX_STDERR:].decode(errors="replace")
    done = incomplete = False
    for line in lines:
        try:
            message = json.loads(line)
        except ValueError:
            continue  # cut off by a kill
        if "finding" in message:
            result.findings.append(Finding.from_dict(message["finding"]))
        elif "tested" in message:
            result.tested.append(Tested(**message["tested"]))
        elif "cursor" in message:
            result.cursor = message["cursor"]
        elif "examined" in message:
            result.examined = message["examined"]
        elif "incomplete" in message:
            incomplete = True
        elif "error" in message:
            result.error_type = message["error"]
        elif "done" in message:
            done = True
    if too_large.is_set():
        result.error_type = "OutputTooLarge"
    elif timed_out:
        result.status = "timeout"
    elif done:
        result.status = "ok"
    else:
        result.error_type = result.error_type or "NoResult"
    result.complete = result.status == "ok" and not incomplete
    return result


def run_checks(keys, config, context_spec: dict, parallel: int = 4, cursors: dict | None = None):
    cursors = cursors or {}

    def one(key):
        request = {"settings": config.settings(key), "context": context_spec, "cursor": cursors.get(key),
                   "item_timeout": config.item_timeout(key)}
        return _run(key, config.timeout(key), request)

    with ThreadPoolExecutor(parallel) as pool:
        return dict(zip(keys, pool.map(one, keys)))
