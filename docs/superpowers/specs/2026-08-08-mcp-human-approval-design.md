# MCP Human Approval — Design Spec

- **Status:** Approved (brainstorming complete), pending implementation plan.
- **Scope:** Fourth sub-project of the v0.5 "Tool and MCP" roadmap milestone,
  after the MCP gateway
  (`docs/superpowers/specs/2026-08-06-mcp-gateway-design.md`), the tool
  sandbox (`docs/superpowers/specs/2026-08-06-tool-sandbox-design.md`), and
  session sticky-taint
  (`docs/superpowers/specs/2026-08-07-mcp-sticky-taint-design.md`). Covers
  **single-approver** human-in-the-loop review for one specific trigger:
  a `tool_sandbox` secret-pattern content-scan hit on `fs_write`. **Not**
  in scope: a general policy-level "requires approval" rule (which would
  touch `permission.py`/`policy.py` for the first time in v0.5 -- rejected
  during brainstorming), and **role-based** approval (no identity/
  authorization system exists anywhere in this project yet; deferred to a
  separate future sub-project).

## Purpose

`tool_sandbox.check()` (shipped in the tool-sandbox sub-project) denies any
`fs_write` whose content matches a secret pattern outright. That's safe,
but absolute: there is no way for an operator to say "yes, that really is
fine, let it through" for a legitimate case the pattern happened to catch
(or to review and consciously allow a borderline one). This sub-project
adds a human-in-the-loop escalation path for exactly that one trigger,
without weakening `tool_sandbox`'s other checks (content-size, `net_connect`
shape, `shell_exec` non-empty stay hard rejects -- they aren't reviewable
one-at-a-time in any meaningful sense) and without touching
`mediator.py`/`permission.py`/`policy.py`/`audit.py`/`tool_sandbox.check()`.

## Architecture

```
fs_write with secret-pattern content
   │
   ▼
tool_sandbox.check() -> (False, "content-scan: possible secret (...)")
   │
   ▼
tool_sandbox.requires_escalation(action, params) -> True   -- NEW, pure
   │
   ▼
_call() (mcp_gateway.py):
   1. audit.append({"decision": "escalate", "reason": ..., ...}) -> seq
      (seq becomes the pending item's id -- no separate id scheme)
   2. write out_dir/pending/<seq>.json (action, resource, reason, requested_at)
   3. poll for out_dir/pending/<seq>.decision.json every 0.5s, up to
      approval_timeout_seconds (default 300):
        a) decision.json appears with "allow"  -> proceed to
           mediator.handle() exactly as if check() had passed -- still
           subject to the Mediator's own policy decision (allow/deny).
           Human approval opens the sandbox gate; it does not bypass policy.
        b) decision.json appears with "deny"   -> audit.append({"decision":
           "reject", "reason": "escalation-denied-by-human: <reason>"})
        c) timeout elapses                      -> the gateway itself
           writes out_dir/pending/<seq>.decision.json ({"decision": "deny",
           "approver": None, "reason": "escalation-timeout"}) -- so the
           item stops showing as pending -- then audit.append({"decision":
           "reject", "reason": "escalation-timeout"})  -- fail-closed
   │
   ▼
one final response returned to the MCP client (blocking call; the client
sees a single allow/deny/reject result, not a two-step "pending" reply)
```

A separate process, `asr approve --out <dir> <id> --decision allow|deny
[--reason TEXT] [--approver TEXT]`, writes the decision file. No change to
`mediator.py`, `permission.py`, `policy.py`, `audit.py`, or
`tool_sandbox.check()`'s existing signature/behavior.

**Why two audit entries for an escalated-then-resolved call, not one
updated entry:** `AuditLog` is append-only and hash-chained by design --
there is no "update" operation, and there shouldn't be (that's the point
of the hash chain). An `"escalate"` entry records the moment of the ask;
a second entry (either the Mediator's own `allow`/`deny`, or a `"reject"`
for a human denial/timeout) records the resolution. Both live in
`audit.jsonl`; like `"reject"`, `"escalate"` is excluded from
`summary.allowed`/`summary.denied` (it isn't a policy decision).

## Components

### `asr/tool_sandbox.py` (additive -- `check()` itself is unchanged)

```python
def requires_escalation(action: str, params: dict) -> bool:
    """True only for an fs.write whose content matched a secret pattern.
    Content-size, net_connect shape, and shell_exec non-empty violations
    always stay hard rejects -- they aren't the kind of thing a human
    reviews case-by-case."""
```

### `asr/mcp_gateway.py`

- `build_server()` gains `approval_timeout_seconds: float = 300.0`.
- Pending file: `out_dir/pending/<seq>.json` =
  `{"id": seq, "action": ..., "resource": ..., "reason": ..., "requested_at": <ISO8601>}`.
  **Deliberately does not include the flagged content itself** -- the
  `reason` string (e.g. `"content-scan: possible secret (aws-access-key)"`)
  tells the approver what kind of hit it was without writing a plaintext
  copy of the suspected secret to disk. This is a security-motivated
  design choice, not an oversight; revisit only if a real workflow proves
  the reason string isn't enough context to decide.
- Decision file: `out_dir/pending/<seq>.decision.json` =
  `{"decision": "allow"|"deny", "approver": str | None, "reason": str | None}`.
  Written either by `asr approve` (human) or by the gateway itself on
  timeout (`approver: None`, `reason: "escalation-timeout"`) -- so
  "pending" always means exactly "no decision file yet", never a stale
  timed-out item lingering forever. Once the poll loop exits (decision
  found or timeout), it does not re-check; a decision file written after
  that point (e.g. a human resolving it moments after the timeout fired)
  is inert -- the call has already returned.
- Polling: `asyncio.sleep(0.5)` in a loop bounded by `approval_timeout_seconds`.

### `asr/cli.py`

- `asr mcp --approval-timeout SECONDS` (default `300`), threaded into
  `build_server(..., approval_timeout_seconds=...)`.
- New subcommand `asr approve`:
  - `asr approve --out <dir> <id> --decision {allow,deny} [--reason TEXT] [--approver TEXT]`
    writes the decision file.
  - `asr approve --out <dir> --list` lists pending items (any
    `out_dir/pending/*.json` without a matching `*.decision.json`).

## Testing

Real MCP protocol via the existing `create_connected_server_and_client_session`
pattern; not mocked, not skip-gated.

- **Unit** (`tests/test_tool_sandbox.py`): `requires_escalation()` -- True
  only for `fs.write` + secret-pattern content; False for content-size
  violations, `net_connect`, `shell_exec`, and clean `fs.write` content.
- **Integration** (`tests/test_mcp_gateway.py`):
  - Approve -> the call resolves through the Mediator's own decision (not
    an automatic allow) -- proves human approval opens the sandbox gate
    without bypassing policy.
  - Explicit human deny -> `decision == "reject"`, reason mentions
    `escalation-denied-by-human`.
  - Timeout (test uses a short `approval_timeout_seconds`, e.g. `0.2`) ->
    `decision == "reject"`, reason mentions `escalation-timeout`.
  - `asr approve --list` shows the correct pending items and omits
    resolved ones.
  - Regression: every existing test -- including the `compromised.json`
    scenario-parity test, which never triggers escalation -- keeps
    passing unchanged.

## Out of scope

- Policy-level "requires approval" rules (would touch `permission.py`/
  `policy.py` for the first time in v0.5 -- explicitly rejected in
  brainstorming).
- Role-based approval (no identity/authorization system exists in this
  project; a separate, larger sub-project if ever needed).
- Escalating anything other than the `fs_write` secret-pattern hit
  (content-size, `net_connect`, `shell_exec` stay hard rejects).
- Writing the flagged content into the pending file.
- A push/notification mechanism to alert an approver that something is
  pending (`asr approve --list` is pull-based, matching this project's
  existing local-operator, filesystem-based state model).
