"""Checks used by the runner tests; registered only with MAINTENANCE_TEST_CHECKS=1."""
import os
import subprocess
import sys
import time

from maintenance.findings import (Cursor, Finding, Incomplete, ItemDone, Items, ItemStart, Progress,
                                  UnitFailed, UnitStart)
from maintenance.registry import check


def finding(subject, message="m"):
    return Finding("demo", "x", "warning", subject, message)


@check("demo", "one")
def one(ctx, settings, cursor):
    print("printed by a check")
    yield finding("s", f"cursor={cursor}")
    yield Cursor({"watermark": "w"})


@check("demo", "raises")
def raises(ctx, settings, cursor):
    raise ValueError("secret-ish text")
    yield


@check("demo", "hangs")
def hangs(ctx, settings, cursor):
    child = subprocess.Popen(["sleep", "600"])
    yield finding("pids", f"{os.getpid()} {child.pid}")
    time.sleep(600)


@check("demo", "loud")
def loud(ctx, settings, cursor):
    sys.stderr.write("e" * (1 << 20))
    for i in range(2000):
        yield finding(str(i), "x" * 600)


@check("demo", "flood")
def flood(ctx, settings, cursor):
    while True:
        yield finding("f", "x" * 100_000)


@check("demo", "partial")
def partial(ctx, settings, cursor):
    yield Incomplete("half")


def _timed(ctx, settings, cursor):
    start = time.time()
    time.sleep(1)
    yield finding("t", f"{start} {time.time()}")


for i in range(6):
    check("demo", f"timed{i}")(_timed)


@check("demo", "unreach")
def unreach(ctx, settings, cursor):
    from maintenance.context import Unreachable
    raise Unreachable("Prefect")
    yield


@check("demo", "timeout")
def timeout_of_context(ctx, settings, cursor):
    from maintenance.findings import Examined
    yield finding("timeout", str(ctx.doip.timeout))
    yield Examined("1 thing")


@check("demo", "listed")
def listed(ctx, settings, cursor):
    from maintenance.findings import Tested
    yield Tested("item", "ok", "detail")


def demo_unit(position):
    return {"checkpoint": "c", "step": "s", "upstream": None, "fingerprint": "f", "position": position}


@check("demo", "items")
def items(ctx, settings, cursor):
    yield Items(("a", "b"))
    yield ItemStart("a")
    for position in range(3):
        yield UnitStart("a", demo_unit(position))
        yield finding(f"u{position}")
        yield Progress("a", {"position": position + 1})
    yield ItemDone("a", True)
    yield finding("after")
    yield ItemStart("b")
    yield UnitStart("b", demo_unit(0))
    time.sleep(600)


@check("demo", "unit_fails")
def unit_fails(ctx, settings, cursor):
    yield ItemStart("x")
    yield UnitStart("x", demo_unit(0))
    yield UnitFailed("x", demo_unit(0), "boom")
    yield ItemDone("x", False, "boom")


@check("demo", "deadline")
def deadline(ctx, settings, cursor):
    yield finding(str(ctx.deadline - time.monotonic()))
