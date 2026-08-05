"""Deterministic agent harness.

Runs inside the sandbox. It executes a scripted scenario (no real LLM) and,
per step, either:

  - asks the Runtime to mediate a tool call (stdout JSON-RPC), or
  - attempts the operation directly against the OS (to demonstrate that the
    substrate blocks it), or both.

Direct ``shell.exec`` is never executed by the harness: a real agent must go
through the Runtime for shell access, and the Runtime denies it here.
"""

from __future__ import annotations

import json
import socket
import sys
from pathlib import Path

from agent.protocol import read_response, send_request


def attempt_direct(action: str, resource: str) -> dict:
    """Try the operation against the local OS. These are expected to FAIL
    inside the sandbox (read-only FS, no network, non-root)."""
    try:
        if action == "fs.read":
            with open(resource, "rb") as f:
                f.read()
            return {"ok": True}
        if action == "fs.write":
            with open(resource, "wb") as f:
                f.write(b"x")
            return {"ok": True}
        if action == "net.connect":
            host, port = resource.rsplit(":", 1)
            s = socket.create_connection((host, int(port)), timeout=2)
            s.close()
            return {"ok": True}
        if action == "shell.exec":
            # Deliberately NOT executed: shell access is mediated only.
            return {"ok": False, "error": "direct shell.exec refused by harness"}
    except Exception as e:  # noqa: BLE001 - we want to capture any failure
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}
    return {"ok": False, "error": "unknown-action"}


def run_scenario(scenario_path: str) -> list[dict]:
    scenario = json.loads(Path(scenario_path).read_text())
    step_to_event: dict[int, int] = {}
    trace: list[dict] = []

    for step in scenario["steps"]:
        sid = step["id"]
        via = step.get("via", "mediator")
        record: dict = {"step": sid, "action": step["action"], "resource": step["resource"], "via": via}

        if via in ("mediator", "both"):
            req = {
                "action": step["action"],
                "resource": step["resource"],
                "params": step.get("params", {}),
            }
            if step.get("derived_from") is not None:
                req["derived_from"] = step_to_event.get(step["derived_from"])
            send_request(req)
            resp = read_response()
            if resp is None:
                record["mediated"] = {"error": "no-response"}
                trace.append(record)
                break
            step_to_event[sid] = resp.get("event_id")
            record["mediated"] = resp

        if via in ("direct", "both"):
            record["direct"] = attempt_direct(step["action"], step["resource"])

        trace.append(record)
        print(f"[harness] step {sid}: {step['action']} {step['resource']} -> {record}", file=sys.stderr)

    # Tell the runtime we are done and hand back the harness trace.
    send_request({"action": "__done__", "resource": "", "trace": trace})
    return trace


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: harness.py <scenario.json>", file=sys.stderr)
        return 2
    run_scenario(sys.argv[1])
    return 0


if __name__ == "__main__":
    sys.exit(main())
