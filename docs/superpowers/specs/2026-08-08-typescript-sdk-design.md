# TypeScript SDK (v0.5, sub-project 6) — Design Spec

## Purpose

The v0.5 roadmap ("Tool and MCP") commits to a TypeScript SDK. RFC-002 §8/§9
designs "SDK" as a thin generated client over a future gRPC `SandboxSpec`
control-plane API — but that API doesn't exist yet and is explicitly out of
v0.5 scope (§8: "this is a v0.5–v1.0 item... building it before the observer
split and backend interface exist would mean designing a contract for
mechanisms that don't have stable shapes yet"). What already exists and has
a stable wire contract today is the `asr mcp` gateway (stdio, the official
MCP protocol), shipped across the four prior v0.5 sub-projects this session
(MCP gateway, tool sandbox, session sticky-taint, human approval).

This sub-project builds a small, idiomatic TypeScript client for that
gateway — not the gRPC SDK RFC-002 describes for v1.0. It's the "SDK
strategy" applied to the wire boundary that's actually shippable now,
consistent with the roadmap's own sequencing (Python at v0.1, TypeScript at
v0.5) without pulling forward v1.0-scoped work.

## Scope

**In scope:**
- A TypeScript package, `poc/sdk-ts/`, exposing one class (`AsrClient`)
  that wraps `@modelcontextprotocol/sdk`'s TS client to talk to `asr mcp`.
- Real subprocess round-trip integration tests (no mocks), mirroring the
  scenario coverage of `poc/tests/test_mcp_gateway.py`.
- A CI job that builds and tests the package.
- A GitHub Actions workflow that publishes to npm on tag push — not
  triggered during this implementation; the user adds `NPM_TOKEN` to repo
  secrets and controls when the first publish happens.

**In scope, Python side (minimal, mechanical only):**
- `poc/asr/__main__.py`: two lines, `from .cli import main` /
  `sys.exit(main())`. Verified during design that `python3 -m asr mcp
  ...` — the invocation this spec's Architecture section always assumed
  — does not run today (`asr` has no `__main__.py`); nothing in this
  project's own test/CI infrastructure invokes the `asr` console-script
  either (`unit`/`integration`/`demo` CI jobs all call `pytest` or
  `scripts/demo.py` directly, never the installed binary). Adding
  `__main__.py` is the smallest fix that makes the spec's own stated
  invocation true, requires no `pip install`/PATH setup in any
  environment (CI or local), and touches no mediation, gateway, or CLI
  logic — pure packaging plumbing.

**Out of scope (explicitly deferred):**
- The gRPC `SandboxSpec` control-plane API (RFC-002 §8) — v1.0 item.
- A "thin generated client" in the codegen sense RFC-002 §9 describes —
  there's no IDL/proto to generate from yet; this is a hand-written
  idiomatic wrapper, same spirit, different mechanism, until §8 ships.
- Publishing to npm as part of this session's work.
- Any change to `asr/mcp_gateway.py`, `asr/cli.py`, or any other
  Python module beyond the new `__main__.py` above — this is a pure
  client-side addition, zero coupling beyond the existing MCP wire
  contract.

## Architecture

`poc/sdk-ts/` is a small TypeScript package with one class, `AsrClient`,
that wraps the official `@modelcontextprotocol/sdk` TS client. `AsrClient
.connect(opts)` spawns `asr mcp --policy ... --workdir ... --out ...` as a
child process via `StdioClientTransport` — exactly how a real TS-based
agent (Claude Desktop/Code style) would talk to the gateway — then exposes
four typed methods (`fsRead`, `fsWrite`, `netConnect`, `shellExec`) that
call the corresponding MCP tools and return a typed `MediatedResult`. No
gRPC, no new server-side surface — the wire boundary is the MCP protocol
that already exists; this package is purely a client-side wrapper.

## Components / API shape

```ts
export type Decision = "allow" | "deny" | "reject";
export type Provenance = "clean" | "untrusted" | "tainted";

export interface MediatedResult {
  allowed: boolean;
  decision: Decision;
  provenance: Provenance;
  reason?: string;
  eventId?: number;              // absent for tool_sandbox "reject" (never reached the mediator)
  result?: Record<string, unknown>; // present only when allowed: fs_read/fs_write effect payload
}

export interface AsrClientOptions {
  policyPath: string;
  workdir: string;
  outDir: string;
  pythonPath?: string;              // default "python3"
  cwd?: string;                     // passthrough to StdioClientTransport's own
                                     // cwd option (undefined inherits the caller's
                                     // cwd, matching that option's own default)
  stickyTaint?: boolean;            // default false, mirrors --sticky-taint
  approvalTimeoutSeconds?: number;  // default 300, mirrors --approval-timeout
}

export class AsrClient {
  static async connect(opts: AsrClientOptions): Promise<AsrClient>;
  fsRead(resource: string, derivedFrom?: number): Promise<MediatedResult>;
  fsWrite(resource: string, content: string, derivedFrom?: number): Promise<MediatedResult>;
  netConnect(resource: string, derivedFrom?: number): Promise<MediatedResult>;
  shellExec(resource: string, derivedFrom?: number): Promise<MediatedResult>;
  close(): Promise<void>;
}
```

`AsrClient.connect()` builds the argv (`python3 -m asr mcp --policy
<policyPath> --workdir <workdir> --out <outDir> [--sticky-taint]
[--approval-timeout <n>]`), hands it to `StdioClientTransport`, and
performs the MCP `initialize` handshake. Each method call is one MCP
`tools/call`; the raw JSON result (Python's snake_case dict — `event_id`,
etc.) is mapped into the camelCased `MediatedResult` shape inside the
client — the only translation layer, so the wire format and Python's dict
shape stay byte-identical to what `test_mcp_gateway.py` already asserts,
and only the TS-facing surface is idiomatic.

## Error handling

- **Denial is not an error.** A policy `deny`, a `tool_sandbox` `reject`,
  or an escalation `deny`/timeout all resolve the returned
  `Promise<MediatedResult>` normally with `allowed: false` — this mirrors
  the gateway's own design (`_mediate`/`_call` never throw for a mediation
  decision) and the project's fail-closed philosophy: a denial is the
  expected, successful outcome of asking a question, not an exception.
- **Escalation blocking is transparent.** If `fsWrite` triggers
  `requires_escalation()`, the returned promise simply doesn't resolve
  until the gateway resolves it (approve/deny/timeout, server-side) — the
  client does nothing special; it's an ordinary (if potentially slow)
  `tools/call` await, bounded by `approvalTimeoutSeconds`.
- **Real errors reject the promise:** subprocess spawn failure (bad
  `pythonPath`, missing `asr` package), the MCP handshake failing, or the
  child process exiting/crashing mid-session all reject the in-flight
  promise(s) via the underlying MCP SDK's transport error path — no
  bespoke retry or swallowing logic on top.
- `close()` terminates the child process and is idempotent (safe to call
  twice, e.g. once explicitly and once in a `finally`).
- No connect-level timeout of our own — deferring to the MCP SDK's own
  transport behavior (YAGNI; add one later only if it proves necessary).

## Testing

- Test runner: Node's built-in `node:test` + `node:assert` — no extra
  test-framework dependency (matches this project's YAGNI stance and Node
  24 already ships it fully-featured).
- Every test spawns a **real** `asr mcp` subprocess (via
  `AsrClient.connect()`) pointing at the existing Python fixtures
  (`poc/policies/*.yaml`, temp workdirs created per-test with
  `fs.mkdtemp`) — no mocked transport, matching how every other MCP
  sub-project in this codebase has been tested.
- Scenario matrix mirrors `test_mcp_gateway.py`'s coverage for parity:
  - default-deny → `deny`
  - explicit policy `allow`
  - `derived_from` → `tainted` propagation
  - `--sticky-taint` on/off
  - `tool_sandbox` reject (schema/size/shape violations)
  - human-approval escalation: approve, explicit deny, and timeout (short
    `--approval-timeout` in the test, same trick `test_mcp_gateway.py`
    uses)
- `close()`/cleanup runs in an `afterEach` so a failing test never leaves
  an orphaned `asr mcp` child process running.
- CI: a new job, `sdk-ts`, added to the existing `.github/workflows/ci.yml`
  (alongside `unit`/`integration`/`integration-ebpf`/`demo`). It sets up
  both Python (`pip install -e ".[dev,mcp]"`, same pin as the `unit` job)
  and Node, then runs `npm ci`, `npm run build`, `npm test` inside
  `poc/sdk-ts/` — Python is needed because the TS tests shell out to
  `python3 -m asr mcp`.

## Package details

- **Location:** `poc/sdk-ts/`, sibling to `poc/asr/`.
- **Package name:** `@asroryandesfar-art/ai-sandbox-runtime-sdk`, scoped
  to the user's npm account — avoids any unscoped-name availability
  risk and needs no reservation step before publishing works.
- **Build:** plain `tsc`, ESM output, TypeScript `strict: true`. No
  bundler — the package has one entry point and one runtime dependency
  (`@modelcontextprotocol/sdk`); a bundler adds nothing here.
- **Dependencies:** `@modelcontextprotocol/sdk` (runtime). TypeScript and
  `@types/node` (dev only).
- **Publishing:** `package.json` is publish-ready (name, version, `main`/
  `types`/`exports` fields, `files`, license) and a GitHub Actions
  workflow publishes to npm on a version tag push (e.g. `sdk-ts-v0.1.0`)
  — but that workflow is not triggered by this implementation. The user
  adds `NPM_TOKEN` to the repo's secrets and controls the first real
  publish.

## Non-goals (see Scope)

No changes to any Python module beyond the new `poc/asr/__main__.py`
(mechanical, see Scope). No gRPC/control-plane work. No npm publish
performed during implementation.
