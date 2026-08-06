# Tool Sandbox — Design Spec

- **Status:** Approved, **revised during implementation** (see "Revision"
  below). Pending completion.
- **Scope:** Second sub-project of the v0.5 "Tool and MCP" roadmap milestone,
  following the MCP gateway
  (`docs/superpowers/specs/2026-08-06-mcp-gateway-design.md`). Covers
  argument-shape validation and secret content scanning for the MCP
  gateway's **existing four tools** (`fs_read`/`fs_write`/`net_connect`/
  `shell_exec`) only. A generic proxy in front of third-party MCP tool
  servers — the other reading of "tool sandbox" — was explicitly
  considered and rejected for this sub-project: it was already scoped
  out once, during the MCP gateway's own brainstorm, as "a materially
  bigger scope (generic upstream MCP server proxying)."

## Revision (2026-08-07)

The originally-approved spec had a `fs_read`/`fs_write` schema rule
"`resource` must start with `/workdir`". Implementation proved it wrong on
two counts, verified against the real code:

1. **It was harmful.** `/etc/shadow` reads are already handled cleanly by
   the mediator as an `explicit-deny` policy decision — which is the PoC's
   *core security demonstration*. The rule intercepted that as a sandbox
   "reject" before the mediator was reached, breaking three pre-existing
   MCP gateway tests and the MCP-vs-`run_offline` scenario-parity contract
   on `compromised.json`.
2. **Its rationale was false.** The rule was justified by an "uncaught
   `SecurityError` for a `/workdir/`-prefixed traversal path" gap. A probe
   showed that gap does not occur for the stated input:
   `/workdir/../../etc/passwd` → clean `default-deny` from the mediator, no
   exception (it matches no allow rule). And the prefix rule wouldn't have
   caught it anyway (it *does* start with `/workdir`).

**Resolution (approved):** drop the `fs_read`/`fs_write` resource-prefix
rule entirely. Keep everything else — content-size limit, secret content
scanning (the real value of this sub-project), `net_connect` `host:port`
validation, `shell_exec` non-empty. Out-of-`/workdir` paths stay the
mediator/policy's job, exactly as before. The rare genuine traversal edge
(a path that policy *allows* yet `_resolve()` rejects) is deferred to when
it's actually needed, to be fixed precisely (containment-after-normalize,
or catching `SecurityError` in the gateway) rather than with a blunt
prefix check that mislabels policy decisions.

## Purpose

The MCP gateway (`asr/mcp_gateway.py`) mediates every tool call through
the existing `Mediator`, but nothing above the mediation layer inspects
the *content* being written. An agent tricked (via prompt injection, the
project's own signature threat model) into writing a credential or API key
into an accessible file has no additional layer catching that beyond
whatever the static policy already allows. Argument-shape validation
(malformed `host:port`, empty shell command, oversized content) is a
smaller secondary benefit — it turns a few would-be downstream errors into
clean, audited rejections.

This sub-project adds one new module for both, without touching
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
| `fs_read`, `fs_write` | *(no resource-shape rule — out-of-`/workdir` paths are the mediator/policy's job; see "Revision" above)* |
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
always reports the same reason):** for `fs_write`, schema validation
(content size) first, then content scanning, each pattern checked in the
table order above, first match wins.

**On any failure (schema or content):** `check()` returns
`(False, reason)` where `reason` names the specific rule that failed
(e.g. `"content-too-large: 1500000 bytes > 1000000 limit"`,
`"content-scan: possible secret (aws-access-key)"`,
`'invalid-resource: must be "host:port"'`). The gateway turns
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
  - `net_connect` with a malformed (non-`host:port`) resource → clean
    `"reject"` result, not a generic `isError: true`.
  - Every existing passing case (legitimate reads/writes/connects,
    denied-by-policy cases including `/etc/shadow` reads reaching the
    mediator's `explicit-deny`, `derived_from` taint propagation, the
    scenario-parity test) continues to pass unchanged -- with the
    resource-prefix rule dropped, this sub-project adds only content
    scanning and argument-shape checks in front of the mediator, and does
    not intercept anything the mediator was already deciding.

## Out of scope

- A generic proxy in front of third-party MCP tool servers (rejected
  scope, see "Scope" above).
- Scanning `fs_read`'s actual file content (it isn't returned by
  `mediator._perform()` today; changing that is a `mediator.py` change,
  a separate decision).
- `MODIFY`/`ESCALATE` decision kinds / human-in-the-loop review of
  flagged content (belongs to the human-approval sub-project).
- Entropy-based or ML-based secret detection.
