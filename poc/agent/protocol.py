"""JSON-RPC-over-stdio helpers used by the agent harness.

The harness writes one JSON request per line to stdout and reads one JSON
response per line from stdin. All diagnostic output goes to stderr so the
stdout channel stays a clean, single-purpose transport.
"""

from __future__ import annotations

import json
import sys


def send_request(req: dict) -> None:
    sys.stdout.write(json.dumps(req) + "\n")
    sys.stdout.flush()


def read_response() -> dict | None:
    line = sys.stdin.readline()
    if not line:
        return None
    try:
        return json.loads(line)
    except json.JSONDecodeError:
        return None
