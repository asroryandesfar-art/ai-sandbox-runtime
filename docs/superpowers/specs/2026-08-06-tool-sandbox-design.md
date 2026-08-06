# Tool Sandbox — Design Spec

- **Status:** Approved (brainstorming complete), pending implementation plan.
- **Scope:** Second sub-project of the v0.5 "Tool and MCP" roadmap milestone,
  following the MCP gateway
  (`docs/superpowers/specs/2026-08-06-mcp-gateway-design.md`). Covers
  schema validation and content/output scanning for the MCP gateway's
  **existing four tools** (`fs_read`/`fs_write`/`net_connect`/
  `shell_exec`) only. A generic proxy in front of third-party MCP tool
  servers — the other reading of "tool sandbox" — was explicitly
  considered and rejected for this sub-project: it was already scoped
  out once, during the MCP gateway's own brainstorm, as "a materially
  bigger scope (generic upstream MCP server proxying)."

## Purpose

The MCP gateway (`asr/mcp_gateway.py`) mediates every tool call through
the existing `Mediator`, but two gaps exist above that mediation layer:

1. Malformed input reaches `mediator.handle()` unfiltered. A resource
   string shaped like a path-traversal attempt (`/workdir/../../etc/passwd`)
   passes the `/workdir/` prefix check policy rules match against, gets
   allowed by policy, and only then hits `mediator._resolve()`'s
   traversal guard — which raises an uncaught `SecurityError`. The write
   or read never happens (real damage is prevented), but the failure
   surfaces as a generic `isError: true` from FastMCP's automatic
   exception handling, not a clean, audited decision.
2. Nothing inspects the *content* being written. An agent tricked (via
   prompt injection, the project's own signature threat model) into
   writing a credential or API key into an accessible file has no
   additional layer catching that beyond whatever the static policy
   already allows.

This sub-project closes both gaps with one new module, without touching
`mediator.py`, `permission.py`, or any other mediation-core file.

## Architecture

```
MCP tool call (fs_read / fs_write / net_connect / shell_exec)
   │
   ▼
tool_sandbox.check(action, resource, params) -> (ok: bool, reason: str)
   │   pure, synchronous, no I/O -- mirrors Policy.allows()'s (bool, reason)
   │   shape exactly, by convention
   │
   ├─ not ok:
   │     audit.append({...decision: "reject"...})   -- same AuditLog
   │     instance the gateway already owns, called directly (not via
   │     mediator.handle()) so the rejection is still in audit.jsonl.
   │     NOT added to mediator.events / provenance graph, so
   │     summary.allowed / summary.denied stay a pure reflection of
   │     policy decisions -- "reject" is a distinct decision label from
   │     "deny" specifically so the two are never conflated.
   │     _refresh_report() runs; response returned to the MCP client
   │     without ever constructing a ToolRequest or calling mediator.
   │
   └─ ok:
         mediator.handle(req) -- completely unchanged from today
```

`mediator.py`, `permission.py`, `policy.py`, `audit.py` (used, not
modified -- `AuditLog.append()` already accepts any dict), `provenance.py`
are untouched.

## Checks

All of `check()`'s rules, in the module docstring as much as in code so
the list stays in one place:

**Schema validation** (argument shape, independent of policy content):

| Action | Rule |
|---|---|
| `fs_read`, `fs_write` | `resource` must start with `mediator.WORKDIR_PREFIX` ("/workdir") -- the constant is imported, not duplicated |
| `fs_write` | `len(params.get("content", "").encode("utf-8"))` must not exceed `MAX_CONTENT_BYTES` (1,000,000) |
| `net_connect` | `resource` must parse as `host:port` via `resource.rsplit(":", 1)`, with the port segment all-digits -- mirrors how `agent/harness.py`'s `attempt_direct()` already parses the same shape |
| `shell_exec` | `resource` must be non-empty after stripping whitespace |

**Content scanning** (`fs_write` only -- `fs_read` never returns file
content, so there is nothing else to scan; see the design discussion
that settled this scope during brainstorming):

A small, high-precision regex list, checked against
`params.get("content", "")`:

| Pattern name | Regex |
|---|---|
| `aws-access-key` | `AKIA[0-9A-Z]{16}` |
| `private-key-header` | `-----BEGIN (RSA \|EC \|OPENSSH )?PRIVATE KEY-----` |
| `github-token` | `gh[pousr]_[A-Za-z0-9]{36,}` |
| `slack-token` | `xox[baprs]-[A-Za-z0-9-]+` |

Deliberately **not** entropy-based or fuzzy: a fixed, small, testable
pattern list keeps false positives near zero and every case
deterministically testable, matching this project's existing bar for the
mediation core.

**Check order (deterministic, so a request failing more than one rule
always reports the same reason):** schema validation for the given
action first (resource shape, then content size for `fs_write`), then
content scanning (`fs_write` only), each pattern checked in the table
order above, first match wins.

**On any failure (schema or content):** `check()` returns
`(False, reason)` where `reason` names the specific rule that failed
(e.g. `"invalid-resource: must be under /workdir/"`,
`"content-too-large: 1500000 bytes > 1000000 limit"`,
`"content-scan: possible secret (aws-access-key)"`). The gateway turns
this into `{"allowed": false, "decision": "reject", "reason": reason,
"provenance": "clean"}` -- the same *shape* the mediator's own deny
responses already use, so an MCP client doesn't need to special-case
"reject" vs "deny" to know the action didn't happen; the label
difference exists for the audit trail and report, not for the client's
error-handling logic.

**Decision, made explicitly during brainstorming and not revisited here:**
a content-scan hit **denies** the write. `DecisionKind` already has
unused `MODIFY`/`ESCALATE` members that would be a more precise fit for
"allow but flag for review," but wiring those up is real design work
that belongs to the (separate, not-yet-brainstormed) human-approval
sub-project, not this one -- introducing them here would be scope creep
into a decision this sub-project didn't sign up to make.

## Testing

- **Unit** (`tests/test_tool_sandbox.py`): `check()` exercised directly
  with valid and invalid cases for every rule in the table above -- no
  MCP, no Mediator, no I/O.
- **Integration** (extends `tests/test_mcp_gateway.py`, real MCP protocol
  via the existing `create_connected_server_and_client_session` pattern):
  - `fs_write` with AWS-key-shaped content → `decision == "reject"`,
    present in `audit.jsonl`, absent from `summary.allowed`/
    `summary.denied`.
  - `fs_read` with a resource outside `/workdir/` → clean `"reject"`
    result, not a generic `isError: true`.
  - Every existing passing case (legitimate reads/writes/connects,
    denied-by-policy cases, `derived_from` taint propagation, the
    scenario-parity test) continues to pass unchanged -- this sub-project
    adds a check in front of the mediator, it does not alter anything
    the mediator itself does.

## Out of scope

- A generic proxy in front of third-party MCP tool servers (rejected
  scope, see "Scope" above).
- Scanning `fs_read`'s actual file content (it isn't returned by
  `mediator._perform()` today; changing that is a `mediator.py` change,
  a separate decision).
- `MODIFY`/`ESCALATE` decision kinds / human-in-the-loop review of
  flagged content (belongs to the human-approval sub-project).
- Entropy-based or ML-based secret detection.
