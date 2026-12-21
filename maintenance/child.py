"""Runs one check in its own process: `python -m maintenance.child <key>`.

stdin: {"settings", "context", "cursor"}. stdout: one JSON object per line. Everything a
check prints goes to stderr, so it cannot disturb the protocol.
"""
import json
import os
import sys
import traceback
from dataclasses import asdict

import checks  # noqa: F401  registers the checks
from maintenance.context import Context, Unreachable
from maintenance.findings import Cursor, Examined, Finding, Incomplete, Tested
from maintenance.registry import REGISTRY


def main(key: str) -> None:
    protocol = os.fdopen(os.dup(1), "w")
    os.dup2(2, 1)

    def send(**message):
        protocol.write(json.dumps(message) + "\n")
        protocol.flush()

    try:
        request = json.load(sys.stdin)
        context = Context(request["context"], timeout=request["item_timeout"])
        for item in REGISTRY[key].func(context, request["settings"], request["cursor"]):
            if isinstance(item, Cursor):
                send(cursor=item.data)
            elif isinstance(item, Tested):
                send(tested=asdict(item))
            elif isinstance(item, Examined):
                send(examined=item.what)
            elif isinstance(item, Incomplete):
                send(incomplete=item.reason)
            else:
                send(finding=item.to_dict())
        send(done=True)
    except Unreachable as exc:
        spec = REGISTRY[key]
        send(finding=Finding(spec.category, spec.name, "warning", exc.source,
                             f"{exc.source} not reachable").to_dict())
        send(incomplete=f"{exc.source} not reachable")
        send(done=True)
    except Exception as exc:
        traceback.print_exc()
        send(error=type(exc).__name__)


if __name__ == "__main__":
    main(sys.argv[1])
