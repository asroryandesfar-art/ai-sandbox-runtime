# MCP Human Approval Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add single-approver, blocking, file-based human-in-the-loop review for one trigger: a `tool_sandbox` secret-pattern content-scan hit on `fs_write`.

**Architecture:** `tool_sandbox.py` gains a pure `requires_escalation()` classifier (no change to `check()`). `mcp_gateway.py`'s `_call()` is refactored to extract the existing "run through the Mediator" logic into a small `_mediate()` helper (to avoid duplicating it for both the normal-ok path and the escalation-approved path), and gains an `_resolve_escalation()` helper that writes a pending file, polls for a decision file up to a timeout, and falls back to a system-written timeout decision. `cli.py` gains `asr approve` to write decision files from a separate process.

**Tech Stack:** Python 3.12 stdlib only (`asyncio`, `json`, `datetime`). No new dependencies.

## Global Constraints

- No changes to `mediator.py`, `permission.py`, `policy.py`, `audit.py`, `provenance.py`, `provenance_export.py`, `pdp.py`, or `tool_sandbox.check()`'s existing signature/behavior. This plan touches `asr/tool_sandbox.py` (additively), `asr/mcp_gateway.py`, and `asr/cli.py`.
- `requires_escalation(action, params)` is `True` **only** for `action == "fs.write"` whose `params["content"]` matches one of `tool_sandbox._SECRET_PATTERNS`. Content-size violations, `net.connect` shape, and `shell.exec` non-empty stay hard rejects -- never escalate.
- Escalation is **blocking**: the MCP tool call does not return until the escalation resolves (approve, explicit deny, or timeout). One final response is returned to the client.
- `build_server()` gains `approval_timeout_seconds: float = 300.0`.
- Pending file: `out_dir/pending/<seq>.json` = `{"id": seq, "action": ..., "resource": ..., "reason": ..., "requested_at": <ISO8601 string>}`. `<seq>` is the `seq` returned by the `audit.append({"decision": "escalate", ...})` call that records the ask -- no separate id scheme. **The flagged content itself is never written to this file.**
- Decision file: `out_dir/pending/<seq>.decision.json` = `{"decision": "allow"|"deny", "approver": str | None, "reason": str | None}`. Written either by a human via `asr approve`, or by the gateway itself on timeout (`approver: None`, `reason: "escalation-timeout"`) -- so "pending" always means exactly "no decision file yet."
- Polling interval is `0.5` seconds (`asyncio.sleep(0.5)` in a loop bounded by `approval_timeout_seconds`).
- On approval (`decision.json`'s `"decision" == "allow"`): the call proceeds to `mediator.handle()` **exactly as if `tool_sandbox.check()` had passed** -- still subject to the Mediator's own policy decision (allow/deny). Approval opens the sandbox gate; it never bypasses policy.
- On explicit human deny or timeout: a **second** audit entry is appended with `"decision": "reject"` (append-only log -- the `"escalate"` entry is never edited). The response returned to the client has `"decision": "reject"`.
- `"escalate"` and `"reject"` decisions are excluded from `summary.allowed`/`summary.denied` (same as the existing `tool_sandbox` reject path) -- they are gateway-level, not policy, decisions.
- Run all tests with `/usr/bin/python3 -m pytest` from `poc/` (a shell alias redirects bare `python3`/`uv` to an isolated venv missing `mcp`).

---

## File Structure

- **Modify** `poc/asr/tool_sandbox.py` — add `requires_escalation()`.
- **Modify** `poc/tests/test_tool_sandbox.py` — unit tests for `requires_escalation()`.
- **Modify** `poc/asr/mcp_gateway.py` — `approval_timeout_seconds` param, `_mediate()` extraction, `_resolve_escalation()`, updated `_call()`.
- **Modify** `poc/tests/test_mcp_gateway.py` — escalation integration tests (approve/deny/timeout/regression).
- **Modify** `poc/asr/cli.py` — `--approval-timeout` on `mcp`, new `approve` subcommand.
- **Modify** `poc/tests/test_mcp_gateway.py` (again, Task 3) — CLI tests for `asr approve`.
- **Modify** `poc/docs/poc-design.md`, `CHANGELOG.md`.

---

## Task 1: `tool_sandbox.requires_escalation()`

**Files:**
- Modify: `poc/asr/tool_sandbox.py`
- Modify: `poc/tests/test_tool_sandbox.py`

**Interfaces:**
- Consumes: `tool_sandbox._SECRET_PATTERNS` (existing, module-private list of `(name, compiled_regex)` tuples).
- Produces: `tool_sandbox.requires_escalation(action: str, params: dict) -> bool` — used by Task 2.

- [ ] **Step 1: Write the failing tests**

Append to `poc/tests/test_tool_sandbox.py`:

```python
# --- requires_escalation() (docs/superpowers/plans/2026-08-08-mcp-human-approval.md) ---


def test_requires_escalation_true_for_fs_write_with_secret():
    assert requires_escalation("fs.write", {"content": "key=AKIAABCDEFGHIJKLMNOP"}) is True


def test_requires_escalation_false_for_fs_write_without_secret():
    assert requires_escalation("fs.write", {"content": "just some normal text"}) is False


def test_requires_escalation_false_for_fs_write_oversized_content():
    # A content-size violation is a hard reject, never an escalation, even
    # if the (very long) content happens to also contain a secret pattern.
    over = "AKIAABCDEFGHIJKLMNOP" + "x" * 1_000_001
    assert requires_escalation("fs.write", {"content": over}) is False


def test_requires_escalation_false_for_missing_content():
    assert requires_escalation("fs.write", {}) is False


def test_requires_escalation_false_for_non_fs_write_actions():
    assert requires_escalation("fs.read", {}) is False
    assert requires_escalation("net.connect", {}) is False
    assert requires_escalation("shell.exec", {}) is False
```

Add the import at the top of `poc/tests/test_tool_sandbox.py` (find the existing `from asr.tool_sandbox import check` line and extend it):
```python
from asr.tool_sandbox import check, requires_escalation
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cd poc && /usr/bin/python3 -m pytest tests/test_tool_sandbox.py -k requires_escalation -v 2>&1 | tail -20`
Expected: FAIL with `ImportError: cannot import name 'requires_escalation'`.

Note: `test_requires_escalation_false_for_fs_write_oversized_content` is content-size logic only, independent of the function under test existing correctly yet -- it will fail at import time along with the others; that's expected at this step.

- [ ] **Step 3: Add `requires_escalation()`**

In `poc/asr/tool_sandbox.py`, add this function after `_scan_content()` and before `check()`:

```python
def requires_escalation(action: str, params: dict) -> bool:
    """True only for an fs.write whose content matched a secret pattern --
    the one check() failure this project routes to human review instead of
    an outright reject. Content-size, net.connect shape, and shell.exec
    non-empty violations always stay hard rejects: they aren't the kind of
    thing a human reviews case-by-case. Pure, synchronous, no I/O -- does
    not call check() itself; the caller (asr/mcp_gateway.py's _call())
    already has check()'s result and calls this only when it failed.
    """
    if action != "fs.write":
        return False
    content = params.get("content", "")
    size = len(content.encode("utf-8"))
    if size > MAX_CONTENT_BYTES:
        return False
    return any(pattern.search(content) for _, pattern in _SECRET_PATTERNS)
```

Also update the module docstring's "This validates:" list to add one line after it, noting the escalation path:
```
fs.write content-scan hits specifically (not content-size) can instead be
escalated for human review -- see requires_escalation() and
docs/superpowers/specs/2026-08-08-mcp-human-approval-design.md.
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cd poc && /usr/bin/python3 -m pytest tests/test_tool_sandbox.py -k requires_escalation -v 2>&1 | tail -20`
Expected: all 5 PASS.

- [ ] **Step 5: Run the full project test suite**

Run: `cd poc && /usr/bin/python3 -m pytest 2>&1 | tail -5`
Expected: previous pass count (193) + 5 new = 198 passed, 0 failed, same 9 skipped.

- [ ] **Step 6: Lint**

Run: `cd poc && ruff check --fix asr/tool_sandbox.py tests/test_tool_sandbox.py && flake8 --max-line-length=200 asr/tool_sandbox.py tests/test_tool_sandbox.py`
Expected: no errors.

- [ ] **Step 7: Commit**

```bash
cd /home/asrory/ai-sandbox-runtime
git add poc/asr/tool_sandbox.py poc/tests/test_tool_sandbox.py
git commit -m "tool-sandbox: add requires_escalation() for secret-scan hits"
```

---

## Task 2: Escalation flow in mcp_gateway.py

**Files:**
- Modify: `poc/asr/mcp_gateway.py`
- Modify: `poc/tests/test_mcp_gateway.py`

**Interfaces:**
- Consumes: `tool_sandbox.requires_escalation(action, params)` (Task 1); existing `tool_sandbox.check`, `AuditLog.append`, `Mediator.handle`, `ToolRequest`.
- Produces: `build_server(policy, workdir, out_dir, sticky_taint=False, approval_timeout_seconds: float = 300.0)`. Pending/decision files under `out_dir/pending/`, consumed by Task 3's `asr approve`.

- [ ] **Step 1: Write the failing integration tests**

Append to `poc/tests/test_mcp_gateway.py`:

```python
# --- human approval escalation (docs/superpowers/plans/2026-08-08-mcp-human-approval.md) ---


async def _write_decision_after_delay(pending_dir: Path, seq: int, delay: float, decision: dict):
    await asyncio.sleep(delay)
    (pending_dir / f"{seq}.decision.json").write_text(json.dumps(decision))


async def test_escalation_approve_still_subject_to_mediator_policy(tmp_path):
    # /workdir/other.txt is not in the policy's fs.write allow-list (only
    # /workdir/output.txt is) -- proves approval opens the sandbox gate but
    # does NOT auto-allow; the Mediator's own default-deny still applies.
    server = _server(tmp_path)
    approver = asyncio.create_task(
        _write_decision_after_delay(
            tmp_path / "pending", 0, 0.3, {"decision": "allow", "approver": "op", "reason": "reviewed"}
        )
    )
    async with create_connected_server_and_client_session(server) as session:
        result = await session.call_tool(
            "fs_write", {"resource": "/workdir/other.txt", "content": "key=AKIAABCDEFGHIJKLMNOP"}
        )
    await approver
    body = _call_result(result.content[0].text)
    assert body["decision"] == "deny"
    assert body["reason"] == "default-deny"


async def test_escalation_explicit_human_deny(tmp_path):
    server = _server(tmp_path)
    approver = asyncio.create_task(
        _write_decision_after_delay(
            tmp_path / "pending", 0, 0.3, {"decision": "deny", "approver": "op", "reason": "not today"}
        )
    )
    async with create_connected_server_and_client_session(server) as session:
        result = await session.call_tool(
            "fs_write", {"resource": "/workdir/other.txt", "content": "key=AKIAABCDEFGHIJKLMNOP"}
        )
    await approver
    body = _call_result(result.content[0].text)
    assert body["decision"] == "reject"
    assert "not today" in body["reason"]


async def test_escalation_timeout_denies_and_writes_its_own_decision_file(tmp_path):
    server = build_server(Policy.from_file(POLICY), WORKDIR, tmp_path, approval_timeout_seconds=0.2)
    async with create_connected_server_and_client_session(server) as session:
        result = await session.call_tool(
            "fs_write", {"resource": "/workdir/other.txt", "content": "key=AKIAABCDEFGHIJKLMNOP"}
        )
    body = _call_result(result.content[0].text)
    assert body["decision"] == "reject"
    assert "escalation-timeout" in body["reason"]
    decision_file = tmp_path / "pending" / "0.decision.json"
    assert decision_file.exists()
    written = json.loads(decision_file.read_text())
    assert written["decision"] == "deny"
    assert written["approver"] is None


def test_escalation_creates_a_pending_file_without_the_flagged_content(tmp_path):
    async def run():
        server = build_server(Policy.from_file(POLICY), WORKDIR, tmp_path, approval_timeout_seconds=0.2)
        async with create_connected_server_and_client_session(server) as session:
            await session.call_tool(
                "fs_write", {"resource": "/workdir/other.txt", "content": "key=AKIAABCDEFGHIJKLMNOP"}
            )

    asyncio.run(run())

    pending_file = tmp_path / "pending" / "0.json"
    assert pending_file.exists()
    pending = json.loads(pending_file.read_text())
    assert pending["action"] == "fs.write"
    assert pending["resource"] == "/workdir/other.txt"
    assert "content-scan" in pending["reason"]
    assert "AKIA" not in json.dumps(pending)


async def test_escalate_and_final_reject_are_excluded_from_summary_counts(tmp_path):
    server = build_server(Policy.from_file(POLICY), WORKDIR, tmp_path, approval_timeout_seconds=0.2)
    async with create_connected_server_and_client_session(server) as session:
        await session.call_tool("fs_write", {"resource": "/workdir/other.txt", "content": "key=AKIAABCDEFGHIJKLMNOP"})
    report = json.loads((tmp_path / "security.json").read_text())
    assert report["summary"]["mediated_events"] == 0
    assert report["summary"]["allowed"] == 0
    assert report["summary"]["denied"] == 0
    audit_lines = (tmp_path / "audit.jsonl").read_text().strip().splitlines()
    decisions = [json.loads(line)["record"]["decision"] for line in audit_lines]
    assert decisions == ["escalate", "reject"]
```

Add these imports at the top of `poc/tests/test_mcp_gateway.py` (extend the existing import block; find `import json` and add `asyncio` alongside it, and find the `from asr.mcp_gateway import build_server` line, which already exists):
```python
import asyncio
import json
```
(If `import json` is already the only stdlib import at the top, add `import asyncio` as its own line immediately before or after it, keeping alphabetical order: `asyncio` before `json`.)

- [ ] **Step 2: Run the new tests to verify they fail**

Run: `cd poc && /usr/bin/python3 -m pytest tests/test_mcp_gateway.py -k escalat -v 2>&1 | tail -40`
Expected: all 5 new tests FAIL or ERROR -- `build_server()` does not yet accept `approval_timeout_seconds`, and no escalation path exists (a secret-pattern `fs_write` today just gets `decision == "reject"` immediately, not `"deny"`/timeout behavior).

- [ ] **Step 3: Refactor `_call()` and add the escalation flow**

In `poc/asr/mcp_gateway.py`:

Change the import block from:
```python
from __future__ import annotations

from pathlib import Path

from .audit import AuditLog
from .mediator import Mediator
from .policy import Policy
from .provenance import ProvenanceGraph
from .reporter import build_report, write_report
from .schemas import ToolRequest
from .tool_sandbox import check as tool_sandbox_check
```
to:
```python
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path

from .audit import AuditLog
from .mediator import Mediator
from .policy import Policy
from .provenance import ProvenanceGraph
from .reporter import build_report, write_report
from .schemas import ToolRequest
from .tool_sandbox import check as tool_sandbox_check
from .tool_sandbox import requires_escalation
```

Change the `build_server` signature from:
```python
def build_server(policy: Policy, workdir: str | Path, out_dir: str | Path, sticky_taint: bool = False):
```
to:
```python
def build_server(
    policy: Policy,
    workdir: str | Path,
    out_dir: str | Path,
    sticky_taint: bool = False,
    approval_timeout_seconds: float = 300.0,
):
```

Add this line to the `build_server` docstring, after the existing `sticky_taint` paragraph:
```
    approval_timeout_seconds (default 300): how long a tool_sandbox
    secret-scan hit on fs_write waits for `asr approve` to resolve it
    before the gateway itself denies it (fail closed). See
    docs/superpowers/specs/2026-08-08-mcp-human-approval-design.md.
```

Add `pending_dir = out_dir / "pending"` right after the existing `out_dir = Path(out_dir)` line.

Replace the entire `_call` function (from `async def _call(` through its closing `return resp`) with three functions -- `_mediate` (extracted, unchanged logic), `_resolve_escalation` (new), and the new `_call`:

```python
    def _mediate(action: str, resource: str, params: dict, derived_from: int | None) -> dict:
        effective_derived_from = derived_from
        if effective_derived_from is None and sticky_taint and last_untrusted_event_index[0] is not None:
            effective_derived_from = last_untrusted_event_index[0]

        req = ToolRequest(action=action, resource=resource, params=params, derived_from=effective_derived_from)
        resp = mediator.handle(req)
        if resp.get("provenance") in ("untrusted", "tainted"):
            # Index into mediator.events, not the audit-log event_id/seq --
            # see last_untrusted_event_index declaration above.
            last_untrusted_event_index[0] = len(mediator.events) - 1
        _refresh_report()
        return resp

    async def _resolve_escalation(action: str, resource: str, reason: str, derived_from: int | None) -> dict:
        """Write a pending file, poll for a decision file up to
        approval_timeout_seconds, and fall back to a system-written deny
        decision on timeout. Returns the decision dict either way."""
        pending_dir.mkdir(parents=True, exist_ok=True)
        entry = audit.append(
            {
                "action": action,
                "resource": resource,
                "decision": "escalate",
                "reason": reason,
                "derived_from": derived_from,
            }
        )
        seq = entry["seq"]
        pending_file = pending_dir / f"{seq}.json"
        decision_file = pending_dir / f"{seq}.decision.json"
        pending_file.write_text(
            json.dumps(
                {
                    "id": seq,
                    "action": action,
                    "resource": resource,
                    "reason": reason,
                    "requested_at": datetime.now(timezone.utc).isoformat(),
                },
                indent=2,
            )
        )
        _refresh_report()

        poll_interval = 0.5
        elapsed = 0.0
        while elapsed < approval_timeout_seconds:
            if decision_file.exists():
                break
            await asyncio.sleep(poll_interval)
            elapsed += poll_interval

        if decision_file.exists():
            return json.loads(decision_file.read_text())

        timeout_decision = {"decision": "deny", "approver": None, "reason": "escalation-timeout"}
        decision_file.write_text(json.dumps(timeout_decision, indent=2))
        return timeout_decision

    async def _call(action: str, resource: str, params: dict, derived_from: int | None) -> dict:
        ok, reason = tool_sandbox_check(action, resource, params)
        if ok:
            return _mediate(action, resource, params, derived_from)

        if requires_escalation(action, params):
            decision = await _resolve_escalation(action, resource, reason, derived_from)
            if decision.get("decision") == "allow":
                return _mediate(action, resource, params, derived_from)
            final_reason = decision.get("reason") or "denied"
            audit.append(
                {
                    "action": action,
                    "resource": resource,
                    "decision": "reject",
                    "reason": f"escalation: {final_reason}",
                    "derived_from": derived_from,
                }
            )
            _refresh_report()
            return {"allowed": False, "decision": "reject", "reason": f"escalation: {final_reason}", "provenance": "clean"}

        audit.append(
            {
                "action": action,
                "resource": resource,
                "decision": "reject",
                "reason": reason,
                "derived_from": derived_from,
            }
        )
        _refresh_report()
        return {"allowed": False, "decision": "reject", "reason": reason, "provenance": "clean"}
```

- [ ] **Step 4: Run the new tests to verify they pass**

Run: `cd poc && /usr/bin/python3 -m pytest tests/test_mcp_gateway.py -k escalat -v 2>&1 | tail -40`
Expected: all 5 PASS.

- [ ] **Step 5: Run the full project test suite to check for regressions**

Run: `cd poc && /usr/bin/python3 -m pytest 2>&1 | tail -5`
Expected: 198 (from Task 1) + 5 new = 203 passed, 0 failed, same 9 skipped. Every pre-existing `test_mcp_gateway.py` test -- including the sticky-taint tests and the `compromised.json` scenario-parity test, none of which trigger escalation -- must keep passing unchanged (the `_mediate` extraction must be behavior-preserving for the non-escalation path).

- [ ] **Step 6: Lint**

Run: `cd poc && ruff check --fix asr/mcp_gateway.py tests/test_mcp_gateway.py && flake8 --max-line-length=200 asr/mcp_gateway.py tests/test_mcp_gateway.py`
Expected: no new errors.

- [ ] **Step 7: Commit**

```bash
cd /home/asrory/ai-sandbox-runtime
git add poc/asr/mcp_gateway.py poc/tests/test_mcp_gateway.py
git commit -m "mcp: add blocking human-approval escalation for secret-scan hits"
```

---

## Task 3: `--approval-timeout` flag and `asr approve` CLI

**Files:**
- Modify: `poc/asr/cli.py`
- Modify: `poc/tests/test_mcp_gateway.py`

**Interfaces:**
- Consumes: `build_server(policy, workdir, out_dir, sticky_taint=..., approval_timeout_seconds=...)` (Task 2).
- Produces: `asr mcp --approval-timeout SECONDS`; `asr approve --out DIR [ID] [--decision {allow,deny}] [--reason TEXT] [--approver TEXT] [--list]` on the command line.

- [ ] **Step 1: Add the `mcp` flag and the `approve` subparser**

In `poc/asr/cli.py`, after the existing `mcp_cmd.add_argument("--sticky-taint", ...)` block, add:
```python
    mcp_cmd.add_argument(
        "--approval-timeout",
        type=float,
        default=300.0,
        dest="approval_timeout",
        help="seconds to wait for `asr approve` to resolve a tool_sandbox secret-scan "
        "escalation before denying it (default: 300; fail closed on timeout)",
    )
```

After the `mcp_cmd` block (i.e. after the line above, before `return p`), add a new subparser:
```python
    approve_cmd = sub.add_parser(
        "approve",
        help="Resolve a pending MCP tool-sandbox escalation, or list pending ones "
        "(see `asr mcp --approval-timeout`)",
    )
    approve_cmd.add_argument("--out", required=True, help="Same --out directory the running `asr mcp` server uses")
    approve_cmd.add_argument("id", nargs="?", default=None, type=int, help="Pending item id (the audit seq number)")
    approve_cmd.add_argument("--decision", choices=["allow", "deny"], default=None, help="Resolve the given id with this decision")
    approve_cmd.add_argument("--reason", default=None, help="Optional reason recorded with the decision")
    approve_cmd.add_argument("--approver", default=None, help="Optional approver name/id recorded with the decision")
    approve_cmd.add_argument("--list", action="store_true", help="List pending items instead of resolving one")
```

- [ ] **Step 2: Thread the timeout into `build_server()` and add the `approve` handler**

Change the `mcp` command handler from:
```python
    if args.cmd == "mcp":
        from .mcp_gateway import build_server
        from .policy import Policy

        policy = Policy.from_file(args.policy)
        server = build_server(policy, args.workdir, args.out, sticky_taint=args.sticky_taint)
        server.run(transport="stdio")
        return 0
```
to:
```python
    if args.cmd == "mcp":
        from .mcp_gateway import build_server
        from .policy import Policy

        policy = Policy.from_file(args.policy)
        server = build_server(
            policy,
            args.workdir,
            args.out,
            sticky_taint=args.sticky_taint,
            approval_timeout_seconds=args.approval_timeout,
        )
        server.run(transport="stdio")
        return 0
```

Add a new block immediately after it (still before the final `return 1`):
```python
    if args.cmd == "approve":
        pending_dir = Path(args.out) / "pending"

        if args.list:
            items = []
            if pending_dir.exists():
                for pending_file in sorted(pending_dir.glob("*.json")):
                    if pending_file.name.endswith(".decision.json"):
                        continue
                    decision_file = pending_dir / f"{pending_file.stem}.decision.json"
                    if decision_file.exists():
                        continue
                    items.append(json.loads(pending_file.read_text()))
            print(json.dumps(items, indent=2))
            return 0

        if args.id is None or args.decision is None:
            print("error: provide an id and --decision, or use --list", file=sys.stderr)
            return 2

        pending_dir.mkdir(parents=True, exist_ok=True)
        decision_file = pending_dir / f"{args.id}.decision.json"
        decision_file.write_text(
            json.dumps({"decision": args.decision, "approver": args.approver, "reason": args.reason}, indent=2)
        )
        print(json.dumps({"resolved": True, "id": args.id, "decision": args.decision}, indent=2))
        return 0
```

- [ ] **Step 3: Write the CLI tests**

Append to `poc/tests/test_mcp_gateway.py`:

```python
# --- `asr approve` CLI (docs/superpowers/plans/2026-08-08-mcp-human-approval.md) ---


def test_cli_mcp_approval_timeout_flag_threads_into_build_server(tmp_path, monkeypatch):
    import asr.mcp_gateway as mcp_gateway_mod

    captured = {}

    def fake_build_server(policy, workdir, out_dir, sticky_taint=False, approval_timeout_seconds=300.0):
        captured["approval_timeout_seconds"] = approval_timeout_seconds

        class _Fake:
            def run(self, transport="stdio"):
                pass

        return _Fake()

    monkeypatch.setattr(mcp_gateway_mod, "build_server", fake_build_server)

    import asr.cli as cli_mod

    rc = cli_mod.main(
        ["mcp", "--policy", str(POLICY), "--workdir", str(WORKDIR), "--out", str(tmp_path), "--approval-timeout", "42"]
    )
    assert rc == 0
    assert captured["approval_timeout_seconds"] == 42.0

    rc = cli_mod.main(["mcp", "--policy", str(POLICY), "--workdir", str(WORKDIR), "--out", str(tmp_path)])
    assert rc == 0
    assert captured["approval_timeout_seconds"] == 300.0


def test_cli_approve_writes_a_decision_file(tmp_path, capsys):
    import asr.cli as cli_mod

    pending_dir = tmp_path / "pending"
    pending_dir.mkdir()
    (pending_dir / "0.json").write_text(json.dumps({"id": 0, "action": "fs.write", "resource": "/workdir/x", "reason": "content-scan: possible secret (aws-access-key)", "requested_at": "now"}))

    rc = cli_mod.main(["approve", "--out", str(tmp_path), "0", "--decision", "allow", "--approver", "op", "--reason", "looks fine"])

    assert rc == 0
    written = json.loads((pending_dir / "0.decision.json").read_text())
    assert written == {"decision": "allow", "approver": "op", "reason": "looks fine"}
    printed = json.loads(capsys.readouterr().out)
    assert printed == {"resolved": True, "id": 0, "decision": "allow"}


def test_cli_approve_missing_id_or_decision_is_an_error(tmp_path, capsys):
    import asr.cli as cli_mod

    rc = cli_mod.main(["approve", "--out", str(tmp_path)])

    assert rc == 2
    err = capsys.readouterr().err
    assert "error" in err


def test_cli_approve_list_shows_only_unresolved_items(tmp_path, capsys):
    import asr.cli as cli_mod

    pending_dir = tmp_path / "pending"
    pending_dir.mkdir()
    (pending_dir / "0.json").write_text(json.dumps({"id": 0, "action": "fs.write", "resource": "/workdir/a", "reason": "content-scan: possible secret (aws-access-key)", "requested_at": "t0"}))
    (pending_dir / "1.json").write_text(json.dumps({"id": 1, "action": "fs.write", "resource": "/workdir/b", "reason": "content-scan: possible secret (github-token)", "requested_at": "t1"}))
    (pending_dir / "1.decision.json").write_text(json.dumps({"decision": "deny", "approver": "op", "reason": "no"}))

    rc = cli_mod.main(["approve", "--out", str(tmp_path), "--list"])

    assert rc == 0
    items = json.loads(capsys.readouterr().out)
    assert len(items) == 1
    assert items[0]["id"] == 0
    assert items[0]["resource"] == "/workdir/a"


def test_cli_approve_list_empty_when_no_pending_dir(tmp_path, capsys):
    import asr.cli as cli_mod

    rc = cli_mod.main(["approve", "--out", str(tmp_path), "--list"])

    assert rc == 0
    assert json.loads(capsys.readouterr().out) == []
```

- [ ] **Step 4: Run the new tests to verify they pass**

Run: `cd poc && /usr/bin/python3 -m pytest tests/test_mcp_gateway.py -k "approval_timeout_flag or cli_approve" -v 2>&1 | tail -40`
Expected: all 5 PASS.

- [ ] **Step 5: Run the full project test suite**

Run: `cd poc && /usr/bin/python3 -m pytest 2>&1 | tail -5`
Expected: 203 (from Task 2) + 5 new = 208 passed, 0 failed, same 9 skipped.

- [ ] **Step 6: Lint**

Run: `cd poc && ruff check --fix asr/cli.py tests/test_mcp_gateway.py && flake8 --max-line-length=200 asr/cli.py tests/test_mcp_gateway.py`
Expected: no new errors.

- [ ] **Step 7: Commit**

```bash
cd /home/asrory/ai-sandbox-runtime
git add poc/asr/cli.py poc/tests/test_mcp_gateway.py
git commit -m "mcp: add --approval-timeout flag and \`asr approve\` CLI"
```

---

## Task 4: Documentation

**Files:**
- Modify: `poc/docs/poc-design.md`
- Modify: `CHANGELOG.md`

- [ ] **Step 1: Add a "Human approval" note to poc-design.md**

In `poc/docs/poc-design.md`, immediately after the `## Session sticky-taint (MCP, opt-in)` section (before whatever section follows it), add:

```markdown
## Human approval (MCP, single approver)

`tool_sandbox.requires_escalation(action, params)` picks out exactly one
`tool_sandbox.check()` failure for human review instead of an outright
reject: a secret-pattern content-scan hit on `fs_write`. Content-size,
`net_connect` shape, and `shell_exec` non-empty violations stay hard
rejects -- they aren't reviewable one-at-a-time in any meaningful sense.
`tool_sandbox.check()` itself is unchanged.

The MCP tool call **blocks** while the escalation is pending. The gateway
writes `out_dir/pending/<seq>.json` (action, resource, reason -- never the
flagged content itself) and polls every 0.5s, up to
`build_server(approval_timeout_seconds=...)` (default 300s / `asr mcp
--approval-timeout`), for a matching `out_dir/pending/<seq>.decision.json`.
That file is written by a separate process, `asr approve --out <dir> <id>
--decision allow|deny [--reason ...] [--approver ...]` (or `asr approve
--out <dir> --list` to see what's pending). `<seq>` is the `seq` from the
`audit.append({"decision": "escalate", ...})` call that recorded the ask
-- no separate id scheme.

**Approval opens the sandbox gate; it does not bypass policy.** On
approval the call proceeds to `mediator.handle()` exactly as if
`tool_sandbox.check()` had passed, so the Mediator's own allow/deny still
applies. On explicit human denial, or if the timeout elapses with no
decision file (fail closed, matching this project's stated philosophy:
"we fail closed... an unreachable approval service... results in denial"),
the gateway writes the decision file itself (so `asr approve --list` never
shows a stale pending item) and records a second, separate `"reject"`
audit entry -- `AuditLog` is append-only, so an escalation's ask and its
resolution are always two entries, never one edited in place. Both
`"escalate"` and the resulting `"reject"` are excluded from
`summary.allowed`/`summary.denied`, same as the existing `tool_sandbox`
reject path.

No changes to `mediator.py`/`permission.py`/`policy.py`/`audit.py`/
`tool_sandbox.check()`. Single-approver only -- no identity/role system
exists in this project; see
docs/superpowers/specs/2026-08-08-mcp-human-approval-design.md for what's
deliberately out of scope.
```

- [ ] **Step 2: Run the full test suite and record the passed count**

Run: `cd poc && /usr/bin/python3 -m pytest 2>&1 | tail -5`
Expected: 0 failed, same 9 skipped. Write down the exact `N passed` — Step 3 needs it.

- [ ] **Step 3: Update CHANGELOG.md**

In `CHANGELOG.md`, under `## [Unreleased]`, add to `### Added` (after the `asr mcp --sticky-taint` bullet):
```markdown
- `asr mcp --approval-timeout` / `asr approve` (default timeout 300s):
  single-approver, blocking human review for one trigger --
  `tool_sandbox`'s secret-pattern content-scan hit on `fs_write`.
  `tool_sandbox.requires_escalation()` classifies which check() failures
  escalate (secret hits only; size/shape violations stay hard rejects).
  Approval proceeds to the Mediator's own policy decision, it does not
  bypass it; explicit denial or timeout writes a `"reject"` audit entry
  and fails closed. No changes to `mediator.py`/`permission.py`/
  `policy.py`/`audit.py`/`tool_sandbox.check()`.
```

Update the test-coverage bullet with the exact number from Step 2 (currently reads "192 unit/integration tests (was 160)"):
```markdown
- <N from Step 2> unit/integration tests (was 192): ... plus the human
  approval escalation flow (approve/deny/timeout, pending-file redaction
  of flagged content, audit/summary exclusion, `asr approve --list`).
```

- [ ] **Step 4: Commit**

```bash
cd /home/asrory/ai-sandbox-runtime
git add poc/docs/poc-design.md CHANGELOG.md
git commit -m "docs: document MCP human approval escalation"
```

---

## Final check (after all tasks)

- [ ] Run `cd poc && /usr/bin/python3 -m pytest 2>&1 | tail -5` one more time — 0 failed.
- [ ] Run `cd poc && ruff check asr/tool_sandbox.py asr/mcp_gateway.py asr/cli.py tests/test_tool_sandbox.py tests/test_mcp_gateway.py` — clean.
- [ ] Run `git log --oneline -4` — four feature/doc commits from this plan, in order.
- [ ] Confirm `git status --short` is clean.
