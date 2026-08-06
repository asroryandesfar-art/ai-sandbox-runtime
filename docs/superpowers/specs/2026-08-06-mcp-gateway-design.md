# MCP Gateway — Design Spec

- **Status:** Approved (brainstorming complete), pending implementation plan.
- **Scope:** First sub-project of the v0.5 "Tool and MCP" roadmap milestone
  (README's roadmap; see also RFC-002 §14's note that Runtime API/SDK/WASM
  items are v0.5–v1.0, not v0.1). This spec covers **only** the MCP
  gateway itself. Tool sandbox (schema validation/output scanning),
  richer provenance tagging, human approval, WASM plugin host, and the
  TypeScript SDK are separate sub-projects, decomposed out of this one
  deliberately — see "Out of scope" below.

## Purpose

Today the only way to exercise the Runtime's mediation pipeline (policy +
PAAC + audit + provenance) is `asr run` against a pre-scripted JSON
scenario (`--offline`) or a locked-down Docker container running the
deterministic test harness (`--live`). Neither is something a real agent
framework can talk to.

This spec adds a third mode: **the Runtime as an MCP server.** Any
MCP-speaking client (Claude Desktop, Claude Code, or any other framework
that speaks the Model Context Protocol) can be pointed at `asr mcp` and
get every file/network/shell tool call mediated by the exact same
`Mediator` — same default-deny policy, same PAAC taint tracking, same
hash-chained audit log, same provenance graph — with zero changes to the
framework itself. This is the "framework-agnostic mediation... natively
through MCP" promise in the README's Core Innovation #4, made real.

## Architecture

```
MCP client (Claude Desktop / Claude Code / any MCP-speaking framework)
   │  stdio JSON-RPC (standard MCP protocol, via the `mcp` Python SDK)
   ▼
asr mcp gateway  (asr/mcp_gateway.py, FastMCP server, in-process)
   │  ToolRequest(action, resource, params, derived_from)
   ▼
Mediator.handle()   ← the exact function run_offline() already calls
   │
   ├─ policy.allows() + PAAC taint classification
   ├─ audit.append()       (hash-chained, asr/audit.py, unchanged)
   ├─ provenance.record()  (graph, asr/provenance.py, unchanged)
   └─ real effect (fs.read / fs.write) performed if allowed
   │
   ▼
write_report(out_dir)  ← re-run after every tool call
```

**No changes to `mediator.py`, `permission.py`, `policy.py`, `audit.py`,
`provenance.py`, or `provenance_export.py`.** The gateway is a pure new
adapter layer: MCP tool-call JSON in, `ToolRequest` out, MCP tool-result
JSON back. This is the same "no rewrite, implement the interface
structurally" discipline already applied to `IsolationBackend` and
`PolicyDecisionPoint`.

**Session lifecycle:** one `Mediator` + `AuditLog` + `ProvenanceGraph` per
**server process**, not per MCP client connection. An operator starts
`asr mcp` once (e.g. as a `command`/`args` entry in Claude Desktop's or
Claude Code's MCP server config) and it lives for the process's lifetime,
accumulating one continuous audit trail across however many tool calls
happen. The report files under `--out` are rewritten after every single
tool call, so `security.json`/`provenance.json`/`provenance-prov.json`/
`attestation.json` are always current and auditable without needing to
stop the server first.

**Resource addressing:** tool arguments use the exact same `/workdir/...`
convention `mediator._resolve()` already expects (mapped to `--workdir`
on the host), not a "natural" relative path. Teaching the gateway to
accept bare relative paths would mean changing `mediator._resolve()`,
which is shared with the `--offline`/`--live` paths and well-tested as
is; instead this is documented in each tool's MCP description. Revisiting
this later (if it proves too awkward for real MCP clients) doesn't
require touching mediation code at all -- it's confined to the adapter
layer.

## Components

### `asr/mcp_gateway.py` (new)

```python
def build_server(policy: PolicyDecisionPoint, workdir: Path, out_dir: Path) -> FastMCP:
    """Construct (but do not run) an MCP server exposing the Mediator's
    four actions as tools. One Mediator/AuditLog/ProvenanceGraph per
    server instance -- see module docstring for the session-lifecycle
    rationale."""
```

Internally:
- Builds one `Mediator(policy, AuditLog(), ProvenanceGraph(), workdir)`.
- Registers four `@mcp.tool()`-decorated async functions, one per
  `Action`: `fs_read`, `fs_write`, `net_connect`, `shell_exec`. Each:
  1. builds a `ToolRequest(action=..., resource=..., params=..., derived_from=...)`
  2. calls `mediator.handle(req)` (synchronous; fast in-memory operation,
     safe to call directly from an async tool handler)
  3. calls `write_report(out_dir, build_report(...), audit, provenance)`
     to refresh the report files
  4. returns the mediator's response dict as the tool result -- **denies
     are a normal result, not a protocol-level error.** The calling agent
     sees `{"allowed": false, "decision": "deny", "reason": ..., ...}`
     and can react to it, exactly the same information `--offline`/
     `--live` reports already surface. Nothing about a deny should look
     like a bug in the transport.
- `shell_exec` is registered even though the default policy always denies
  it (no `_perform()` handling exists for it either) -- so default-deny
  is visible and testable through MCP too, not silently hidden by simply
  not exposing the tool.

Tool signatures:
```python
async def fs_read(resource: str, derived_from: int | None = None) -> dict: ...
async def fs_write(resource: str, content: str, derived_from: int | None = None) -> dict: ...
async def net_connect(resource: str, derived_from: int | None = None) -> dict: ...
async def shell_exec(resource: str, derived_from: int | None = None) -> dict: ...
```

`derived_from` mirrors `ToolRequest.derived_from` exactly: an optional
integer index into this session's prior mediated events. **Taint
propagation stays declared, not automatic** -- the same honest limitation
the project already documents ("Provenance propagation is declared
(derived_from), not automatic byte-level taint"). A real MCP client like
Claude Desktop will not know to set this field on its own; without it,
taint does not propagate across tool calls in an MCP session. This is a
deliberate scope decision (see "Out of scope"), not an oversight -- a
smarter heuristic (e.g. session-level "sticky taint" after an untrusted
read) is real, separable follow-on work.

### `asr/cli.py`

New subcommand:
```
asr mcp --policy POLICY.yaml --workdir DIR --out DIR
```
Calls `build_server(...).run(transport="stdio")`. Blocking for the
process's lifetime, matching the "one server process, config once"
session model above. No Docker, no substrate, no observer -- this is
in-process mediation only, the same execution model as `--offline`.

### Dependency scoping

`mcp` (the official Python SDK) becomes an optional dependency:
```toml
[project.optional-dependencies]
mcp = ["mcp"]
```
Imported lazily inside `asr/mcp_gateway.py`, never at the top of
`cli.py` or any module `asr run --offline`/`asr run --live` needs --
same lazy-import discipline already used for `bcc` (observer_ebpf.py)
and `sigstore` (attest_sigstore.py). `asr run` continues to need nothing
beyond PyYAML.

`pytest-asyncio` becomes a dev dependency (the `mcp` SDK is
asyncio-based; test functions exercising it are `async def`).

## Testing

Unlike `observer_ebpf.py`'s BPF program and `attest_sigstore.py`'s
signing call, **the `mcp` package is genuinely importable and usable in
this environment** -- confirmed via `FastMCP`, `mcp.client.stdio`, and
`mcp.shared.memory.create_connected_server_and_client_session` all
working. This gets real, non-mocked test coverage, not a capability-gated
skip:

- **Unit-level** (`tests/test_mcp_gateway.py`): `build_server()` returns
  a `FastMCP` with exactly the four expected tools registered, with the
  expected parameter shapes.
- **Integration-level, real protocol, in-process** (no subprocess, no
  Docker): `mcp.shared.memory.create_connected_server_and_client_session`
  connects a real `ClientSession` to a `build_server()` instance in the
  same process. The test then re-runs the `compromised.json` scenario's
  steps as real MCP `call_tool()` invocations (not scenario replay) and
  asserts:
  - `/etc/shadow` read is denied, `evil.example.com` connect is denied
  - the audit chain verifies
  - `provenance-prov.json`/`attestation.json` written under `--out`
    reflect the session (tainted path present, matching what
    `run_offline` produces for the same scenario -- a parity check, the
    same kind already done for strace vs. eBPF observers)
  - `list_tools()` returns exactly `fs_read`/`fs_write`/`net_connect`/
    `shell_exec`
- These tests are **not** `pytest.mark.integration`-gated (that marker
  means "needs Docker" in this project) and are **not** skipped -- `mcp`
  being unavailable would be a real environment gap worth failing loudly
  on, not a routine skip, since (unlike bcc/sigstore) there's no reason
  to expect it missing in a normal dev/CI environment once it's an
  installable optional extra.

## Out of scope (separate v0.5 sub-projects, not this spec)

- **Tool sandbox** (schema validation + output scanning of arbitrary
  third-party MCP tool calls) -- a materially bigger scope (generic
  upstream MCP server proxying), decomposed out during brainstorming.
- **Richer provenance tagging** / sticky-taint heuristics for MCP
  sessions where the client never sets `derived_from`.
- **Human approval** (single/role-based) workflows.
- **WASM plugin host** (RFC-002 §10 already has a design sketch).
- **TypeScript SDK.**
- **HTTP/SSE transport** -- stdio only for this increment; the natural
  next transport once stdio is proven.
- Any change to `mediator.py`'s resource-addressing convention.
