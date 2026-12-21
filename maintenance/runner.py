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
RESERVE = 60  # checks stop starting work this long before their time limit


@dataclass
class ItemResult:
    started: bool = False
    done: bool = False
    ok: bool = False
    reason: str = ""
    findings: list = field(default_factory=list)
    tested: list = field(default_factory=list)
    state: dict | None = None  # from the last finished unit
    failed_unit: dict | None = None  # failed, or running when the check ended
    open_unit: dict | None = None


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
    items: dict = field(default_factory=dict)
    item_names: list | None = None


def _item_message(result, message) -> bool:
    def item(name):
        return result.items.setdefault(name, ItemResult())

    if "items" in message:
        result.item_names = message["items"]
    elif "item_start" in message:
        item(message["item_start"]).started = True
    elif "item_done" in message:
        end = message["item_done"]
        found = item(end["item"])
        found.done, found.ok, found.reason = True, end["ok"], end["reason"]
    elif "unit_start" in message:
        item(message["unit_start"]["item"]).open_unit = message["unit_start"]["unit"]
    elif "unit_failed" in message:
        found = item(message["unit_failed"]["item"])
        found.failed_unit, found.open_unit = message["unit_failed"]["unit"], None
    elif "progress" in message:
        found = item(message["progress"]["item"])
        found.state, found.open_unit = message["progress"]["state"], None
    elif "item" in message and "finding" in message:
        item(message["item"]).findings.append(Finding.from_dict(message["finding"]))
    elif "item" in message and "tested" in message:
        item(message["item"]).tested.append(Tested(**message["tested"]))
    else:
        return False
    return True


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
        if _item_message(result, message):
            continue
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
    for item in result.items.values():
        item.failed_unit = item.failed_unit or item.open_unit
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
                   "item_timeout": config.item_timeout(key), "deadline_seconds": config.timeout(key) - RESERVE}
        return _run(key, config.timeout(key), request)

    with ThreadPoolExecutor(parallel) as pool:
        # longest first: the long checks must not queue behind each other within the flow's time limit
        futures = {key: pool.submit(one, key) for key in sorted(keys, key=config.timeout, reverse=True)}
        return {key: futures[key].result() for key in keys}
