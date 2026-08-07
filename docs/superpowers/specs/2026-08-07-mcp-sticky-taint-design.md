# MCP Session Sticky-Taint — Design Spec

- **Status:** Approved (brainstorming complete), pending implementation plan.
- **Scope:** Third sub-project of the v0.5 "Tool and MCP" roadmap milestone,
  after the MCP gateway
  (`docs/superpowers/specs/2026-08-06-mcp-gateway-design.md`) and the tool
  sandbox (`docs/superpowers/specs/2026-08-06-tool-sandbox-design.md`).
  Adds automatic, session-scoped taint propagation to the MCP gateway so
  Provenance-Aware Access Control (PAAC) works for real MCP clients that
  do not thread `derived_from` themselves.

## Purpose

PAAC — detecting indirect prompt injection by tracking that a privileged
action was influenced by untrusted data — is the PoC's signature
contribution. Today it only fires when the caller explicitly sets
`ToolRequest.derived_from` linking a privileged action back to an
untrusted read. The mediator's `_input_taint()` propagates taint *only*
along those explicit links.

A real MCP client (Claude Desktop, Claude Code) will not set
`derived_from` on its own. So the exact attack PAAC exists to catch —
read a poisoned inbox message, then exfiltrate — goes **undetected**
through the MCP gateway today: the untrusted read is tagged `untrusted`,
but the subsequent write, lacking a `derived_from`, is computed `clean`,
and `has_tainted_path()` never fires.

This sub-project closes that gap with an **opt-in, session-scoped
sticky-taint** behavior in the MCP gateway, with **zero changes to
`mediator.py`, `permission.py`, or `tool_sandbox.py`**.

## Model

**Sticky for the session's lifetime.** Once a session reads untrusted data
(e.g. a `fs.read` of a declared taint source like `/workdir/inbox/**`),
every subsequent action in that session is treated as tainted until the
session ends. This matches PAAC's stated philosophy — a "conservative
over-approximation" that "will sometimes flag benign actions" (README
FAQ) — and the injection threat model: once the agent's context has
ingested the poisoned message, everything it does afterward is suspect.
Reading clean data afterward does **not** cleanse the session.

**Uniform.** The synthetic taint link is injected for *any* action lacking
an explicit `derived_from` once the session is tainted — not only
privileged ones. This is the simplest rule and the most accurate model of
"the agent's context is contaminated."

## Architecture

All logic lives in `asr/mcp_gateway.py`. No mediation-core file changes.
The gateway tracks one piece of session state, `last_untrusted_event_id:
int | None`, and injects it as a synthetic `derived_from` so the
mediator's **existing** `_input_taint()` does the propagation.

```
MCP tool call  (after it passes tool_sandbox.check)
   │
   ▼
_call(action, resource, params, derived_from):
   effective_derived_from =
       derived_from                    # explicit client value -> always wins
       else last_untrusted_event_id    # sticky_taint ON AND session already tainted
       else None                       # (unchanged legacy behavior)
   │
   ▼
resp = mediator.handle(ToolRequest(..., derived_from=effective_derived_from))
   │   ← the EXISTING _input_taint() computes TAINTED on its own
   ▼
after return: if resp's event provenance in {"untrusted", "tainted"}:
      last_untrusted_event_id = resp["event_id"]   # session becomes/stays tainted
```

- **Opt-in flag, default OFF.** `build_server(policy, workdir, out_dir,
  sticky_taint: bool = False)` and `asr mcp --sticky-taint`. With the flag
  OFF (the default), `last_untrusted_event_id` is never injected, so
  behavior and MCP-vs-`run_offline` parity are byte-for-byte identical to
  today.
- **Explicit `derived_from` always wins.** A client that threads its own
  `derived_from` is never overridden by the session state.
- **Rejects are orthogonal.** A `tool_sandbox.check()` rejection never
  reaches the mediator and never updates the taint state.
- **How the session first becomes tainted:** the first untrusted event is
  a `fs.read` of a declared taint source, which `permission.decide()`
  tags `untrusted` regardless of `derived_from`. The gateway records its
  `event_id` after the call, and that id seeds all later synthetic links.

## Components

### `asr/mcp_gateway.py`

- `build_server()` gains a `sticky_taint: bool = False` parameter.
- A closure-local mutable holder for `last_untrusted_event_id` (e.g. a
  one-element list or a small state object, since `_call` is a nested
  async function that must mutate it).
- `_call()` computes `effective_derived_from` per the architecture above,
  passes it to the `ToolRequest`, and after `mediator.handle()` returns,
  updates `last_untrusted_event_id` when the response's `provenance` is
  `"untrusted"` or `"tainted"`. (The mediator response dict already
  carries both `event_id` and `provenance`.)

### `asr/cli.py`

- The `mcp` subcommand gains `--sticky-taint` (a `store_true` flag,
  default `False`), threaded into `build_server(..., sticky_taint=...)`.

No other files change.

## Testing

Real MCP protocol via the existing
`create_connected_server_and_client_session` pattern; not mocked, not
skip-gated.

- **Sticky ON, no explicit `derived_from`:** `fs_read`
  `/workdir/inbox/message.txt` (→ `untrusted`), then `fs_write`
  `/workdir/output.txt` with **no** `derived_from` → assert the write's
  `provenance == "tainted"` and `security.json`'s
  `tainted_provenance_path == true`. This is the core proof PAAC now works
  for a client that doesn't thread `derived_from`.
- **Sticky OFF (default), same sequence:** the write stays `clean` and
  `tainted_provenance_path == false` — proof the default preserves legacy
  behavior with zero regression.
- **Explicit `derived_from` still wins under sticky ON:** a client that
  passes its own `derived_from` is honored, not overridden by session
  state.
- **Clean session stays clean under sticky ON:** with the flag on but no
  untrusted read yet, an ordinary write is still `clean` (no
  `last_untrusted_event_id` to inject).
- **CLI flag:** `asr mcp --sticky-taint` threads into
  `build_server(sticky_taint=True)` (same arg-threading test style already
  used for `--observer`/`--policy`).
- **Regression:** every existing `test_mcp_gateway.py` test — tool
  registration, allow/deny, the tool-sandbox reject path, the
  `compromised.json` scenario-parity test — must keep passing unchanged,
  because the default is OFF.

## Out of scope

- Reset-on-clean-read (rejected: reading clean data doesn't cleanse a
  contaminated session).
- Applying sticky taint to `run_offline()` (it replays explicit
  `derived_from` links from scripted scenarios; changing it would alter
  offline reports and other tests — out of scope, and the reason the flag
  defaults OFF so MCP↔offline parity holds).
- Any change to `mediator.py` / `permission.py` / the taint computation
  itself.
- Byte-level / automatic data-flow taint (still declared links plus this
  session heuristic; true dataflow taint remains future work).
- A `report` field recording that sticky-taint was on — the provenance
  edges in the report already show the resulting taint; adding a metadata
  field would touch `build_report()`'s signature for no real gain.
