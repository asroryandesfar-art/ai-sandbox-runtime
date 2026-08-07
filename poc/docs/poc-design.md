# AI Sandbox Runtime — PoC Design (as implemented)

This documents what was **actually built** in `poc/`, how it maps to the ten
PoC acceptance criteria, and its honest limitations. It is intentionally short.

## What the PoC proves

That the Runtime can isolate an AI agent at two independent layers:

1. **Mediation layer (deterministic):** every privileged action the agent
   attempts is decided by a default-deny policy, recorded in a hash-chained
   audit log, and reflected in a taint-aware provenance graph and a
   deterministic risk score.
2. **Substrate layer (real isolation):** the agent runs in a locked-down
   Docker container (`--network=none`, `--read-only`, `--cap-drop=ALL`,
   seccomp denylist, cgroup limits, unprivileged user) and its real syscalls
   are captured -- by `strace` (dev/demo) or by host-side eBPF (production
   path, see "Observer modes" below) -- so blocked file/network attempts
   appear as evidence in the report.

If either layer fails, the other still holds.

## Component map

| Module | Role |
|---|---|
| `asr/pdp.py` | `PolicyDecisionPoint` interface (allows/taint_of/digest) every policy engine implements |
| `asr/policy.py` | `Policy`/`GlobPolicyDecisionPoint`: default-deny loader + glob matcher, explicit-deny precedence; the default PDP implementation |
| `asr/permission.py` | deterministic per-action decision + provenance (PAAC core), unconditional on which PDP is plugged in |
| `asr/mediator.py` | the chokepoint: decides, audits, records provenance, performs allowed effects |
| `asr/provenance.py` | taint-tagged data-lineage graph (JSON + DOT); edges carry `derived_from` |
| `asr/provenance_export.py` | PROV-O graph export + in-toto Statement (`security.json`'s canonical digest as subject) |
| `asr/attest_sigstore.py` | opt-in Sigstore keyless signing of an in-toto Statement (`asr attest --sign`) |
| `asr/audit.py` | append-only, hash-chained, tamper-detectable log |
| `asr/risk.py` | deterministic weighted scorer + verdict thresholds |
| `asr/observer.py` | `Observer` interface + `ObserveTarget` + `StraceObserver` (dev/demo) |
| `asr/observer_ebpf.py` | `EBPFObserver`: host-side, cgroup-scoped eBPF tracepoints (production path) |
| `asr/isolation.py` | `IsolationBackend` interface (start/pid/stop) every substrate implements |
| `asr/sandbox.py` | `Sandbox`/`DockerBackend`: the `Lite`-tier `IsolationBackend` implementation (build + locked-down run); `observer_mode` selects whether the container command is strace-wrapped |
| `asr/reporter.py` / `asr/runtime.py` / `asr/cli.py` | report assembly, orchestration, CLI |
| `asr/mcp_gateway.py` | `build_server()`: exposes the Mediator as a real MCP server (stdio, `asr mcp`) |
| `asr/tool_sandbox.py` | `check()`: schema validation + secret-pattern content scanning in front of the MCP gateway's four tools |
| `agent/harness.py` | deterministic agent that runs the scenario (no LLM) |

## How the 10 criteria are met

| # | Criterion | Where |
|---|---|---|
| 1 | Runtime creates sandbox | `sandbox.Sandbox.start` |
| 2 | Agent runs in sandbox | `agent/harness.py` inside the container |
| 3 | Syscalls logged | `StraceObserver` (strace traces) or `EBPFObserver` (host-side tracepoints), selected by `observer_mode` |
| 4 | File access logged | mediator file events + strace `openat`/`unlink` |
| 5 | Network requests logged | mediator + strace `connect` (fails under `--network=none`) |
| 6 | Provenance graph | `provenance.ProvenanceGraph` -> `provenance.json`/`.dot` |
| 7 | Security report | `reporter.build_report` -> `security.json` |
| 8 | Risk score | `risk.score` (deterministic) |
| 9 | Default-deny | `policy.allows` returns `default-deny` for anything unlisted |
| 10 | Blocks unauthorized | mediator `deny` (layer 1) + container hardening (layer 2) |

## Modes

- **`--offline`** (no Docker): replays the scenario's mediated steps in-process.
  Runs anywhere; used by the always-green E2E test. Demonstrates criteria
  6–10 and the mediation side of 1–2.
- **live** (Docker): full container + an observer. Demonstrates the substrate
  side of 2–5 and 10. Integration tests under `@pytest.mark.integration`.

## Observer modes (live only)

`--observer strace` (default) or `--observer ebpf`, matching `asr/observer.py`'s
`StraceObserver` / `asr/observer_ebpf.py`'s `EBPFObserver`. Both implement the
same `Observer` interface (`attach`/`detach`) and produce the same
`SubstrateEvent` shape, so everything downstream (reporter, risk score) is
observer-agnostic; `security.json`'s top-level `observer_mode` field records
which one produced a given report.

- **strace**: the container's command is wrapped with `strace -ff`; capture
  begins as a side effect of starting the process, so `attach()` is a no-op
  and `detach()` just parses `/trace/trace.*` after the container exits.
  Uses `seccomp/deny.json`, which intentionally allows `ptrace`.
- **ebpf**: the agent runs bare -- no in-container wrapper, no `ptrace`
  needed. `EBPFObserver.attach()` resolves the container's cgroup-v2 id from
  its host PID (`Sandbox.pid()`) and loads a BPF program that traces the same
  syscall set from the *host*, scoped to that cgroup so every forked child is
  captured automatically. Uses `seccomp/deny-ebpf.json`, which additionally
  denies `ptrace`, `bpf`, and `perf_event_open` to the agent itself -- it
  never needs any of them. `asr.observer_ebpf.check_capability()` reports
  whether this host can attempt it at all (bcc bindings + root or
  CAP_BPF+CAP_PERFMON, or unprivileged BPF loading enabled); `attach()`
  raises rather than silently falling back to strace if unavailable, per
  this project's fail-closed stance.

## Isolation backend

`asr/isolation.py`'s `IsolationBackend` protocol (`start`/`pid`/`stop`) is
what `runtime.py`'s mediation loop actually calls on a substrate. It's
deliberately smaller than docs/RFC-002-architecture-v2.md #5's illustrative
`SandboxSpec`/`SandboxHandle` shape -- those are the future Runtime API's
vocabulary (#8), sequenced after this so it can be designed against a
stable interface instead of a guessed one (#14).

`Sandbox` (`asr/sandbox.py`) already had all three methods, so it satisfies
the protocol structurally with no rewrite; `DockerBackend = Sandbox` is an
explicit alias giving it the name the interface uses. It's still the only
implementation -- `GVisorBackend` (`Strong` tier) and `MicroVMBackend`
(`Max` tier) are future work behind the same three methods, per the
README's existing roadmap.

## Provenance exports and attestation

`asr/provenance.py`'s graph (`to_json`/`to_dot`) is unchanged and still
what `security.json` and the demo's `.dot` rendering use. Two additive
exports sit next to it, per docs/RFC-002-architecture-v2.md #6:

- **`provenance-prov.json`** (`provenance_export.to_prov_o`): the same
  graph in W3C PROV-O vocabulary (`prov:Entity`/`prov:Activity`/
  `prov:Agent`). Taint and decision have no PROV-O equivalent -- PAAC is
  this project's own contribution -- so they ride along as an `asr:`
  extension. `derived_from` (now an explicit field on graph edges, was
  only implicit in `mediator._input_taint` before) becomes
  `prov:wasInformedBy` between activities, giving taint-propagation
  lineage a standard shape an external PROV consumer can walk.
- **`attestation.json`** (`provenance_export.to_intoto_statement`): an
  unsigned in-toto Statement whose subject digest is the canonical
  (RFC-8785-flavored) SHA-256 of the same report object written to
  `security.json`. `predicateType` is project-specific -- no existing
  standard predicate models "an AI sandbox runtime's per-action policy
  decisions"; SLSA's provenance predicate is about build provenance, a
  different concept.

Both are written unconditionally by `reporter.write_report()` -- they're
deterministic and local, no network. **Signing is not.**
`asr/attest_sigstore.py` wraps Sigstore's keyless flow (cosign/Fulcio/
Rekor) behind `check_capability()` + `sign_statement()`, invoked only via
`asr attest --in attestation.json --sign`, never automatically. Two
reasons this stayed opt-in rather than wired into `run_live`/CI like the
eBPF observer was: keyless signing needs an OIDC identity this dev/test
environment doesn't have, and Rekor's transparency log is public and
append-only -- signing throwaway demo/test data on every run would
permanently publish it. `sign_statement()`'s call against the `sigstore`
package is written to the best available understanding of its API but,
like `observer_ebpf.py`'s BPF program, **has not been exercised against a
real install** -- see that module's docstring.

## Policy engine

`asr/pdp.py`'s `PolicyDecisionPoint` protocol (`allows`/`taint_of`/
`digest`) is what `permission.py`'s PAAC layer actually calls on a policy
engine. It's scoped to that, not to a full `ActionRequest`/`Decision`
Runtime-API shape -- same reasoning as `IsolationBackend` above. The
v1.0 roadmap already commits to *both* OPA and Cedar adapters; without a
shared interface each would bolt onto `permission.py` directly and the
next backend after that would be a third bespoke integration. This
interface is what makes "adapter" literally true.

`Policy` (`asr/policy.py`) already had `allows()`/`taint_of()`, so it
satisfies the protocol structurally; `digest()` was added alongside it --
a canonical SHA-256 over the policy's own rules, satisfying the
interface's "versioned" requirement. `GlobPolicyDecisionPoint = Policy`
is an explicit alias, same pattern as `DockerBackend = Sandbox`. It's
still the only implementation; OPA/Cedar adapters are future work behind
the same three methods.

Two things make the interface more than a declaration:

- `permission.decide()`'s `policy` parameter is typed
  `PolicyDecisionPoint`, not `Policy` -- a real (if purely
  annotation-level, Python doesn't enforce type hints) boundary at the one
  call site PAAC actually depends on a policy engine through.
  `tests/test_pdp.py`'s `FakePDP` -- a policy engine that isn't `Policy`
  at all -- is driven through `permission.decide()` to prove this is
  genuinely swappable, not just typed that way.
- `Policy.digest()` flows into a run's attestation: `runtime.py` computes
  it once per run and threads it through `build_report()`'s
  `policy_digest` into `security.json` and, from there, into
  `attestation.json`'s `predicate.policyDigest` (asr/provenance_export.py
  #6). A report is now traceable to the exact policy that produced it.
  "Signed" (the policy itself as a Sigstore-attestable artifact) is future
  work once `asr/attest_sigstore.py` extends past single-report
  attestations.

## MCP gateway

`asr mcp --policy POLICY.yaml --workdir DIR --out DIR` runs the Runtime
as a real MCP server (stdio, via the official `mcp` SDK's `FastMCP`).
Any MCP-speaking client -- Claude Desktop, Claude Code, or anything else
that speaks the protocol -- gets `fs_read`/`fs_write`/`net_connect`/
`shell_exec` tools, each mediated by the exact same `Mediator.handle()`
`run_offline()` already calls. No changes anywhere in the mediation core
(`mediator.py`, `permission.py`, `policy.py`, `audit.py`, `provenance.py`)
-- `asr/mcp_gateway.py` is a pure adapter layer.

One `Mediator`/`AuditLog`/`ProvenanceGraph` per **server process**, not
per client connection -- an operator starts `asr mcp` once (e.g. as an
MCP server entry in Claude Desktop's or Claude Code's config) and it
accumulates one continuous audit trail for as long as it runs. Every
tool call rewrites the report files under `--out`, so they're always
current and auditable without stopping the server.

Resource arguments keep the same `/workdir/...` addressing
`mediator._resolve()` already expects -- documented in each tool's
description rather than changing resolution logic, which is shared with
`--offline`/`--live`.

`derived_from` mirrors `ToolRequest.derived_from` exactly and stays
**declared, not automatic** -- a real MCP client won't set it on its own
without being told to, so taint does not propagate across tool calls
unless the caller explicitly passes it. This is the same honest
limitation already documented for the scripted scenarios, not a new one.

Denials are normal tool results (`allowed: false`, with `reason`), never
protocol-level errors -- verified: FastMCP already converts a genuinely
unhandled exception into an `isError: true` result on its own, so no
manual exception handling was needed for this.

`mcp` is an optional dependency (`pip install .[mcp]`), imported lazily
inside `mcp_gateway.py` only -- `asr run` needs nothing beyond PyYAML.

Unlike `observer_ebpf.py`'s BPF program and `attest_sigstore.py`'s
signing call, **this was verified end-to-end in the environment it was
written in** -- the `mcp` package is genuinely importable and usable
here, so `tests/test_mcp_gateway.py` is real integration coverage (via
`mcp.shared.memory.create_connected_server_and_client_session`, real MCP
protocol messages, no subprocess, no mocking), not capability-gated.

See docs/superpowers/specs/2026-08-06-mcp-gateway-design.md for the full
design, including what's deliberately out of scope (tool sandbox with
schema validation/output scanning, richer provenance tagging, human
approval, WASM plugin host, TypeScript SDK, HTTP/SSE transport -- all
separate v0.5 sub-projects).

## Tool sandbox

`asr/tool_sandbox.py`'s `check(action, resource, params) -> (bool, reason)`
runs in `mcp_gateway.py`'s `_call()` before a `ToolRequest` is ever
constructed. It mirrors `Policy.allows()`'s `(bool, reason)` shape by
convention. Its main job is content scanning; argument-shape validation
is a smaller secondary benefit:

- `fs_write`'s `content` is scanned against a small, high-precision
  regex list (AWS access keys, PEM private key headers, GitHub/Slack
  tokens) -- not entropy-based, to keep false positives near zero and
  every case deterministically testable. This is the layer that catches
  an agent tricked (via prompt injection) into writing a credential into
  an accessible file, even when static policy would allow the write.
- Argument shape: `fs_write` content size is capped; `net_connect`
  must be `host:port`; `shell_exec` must be non-empty. These turn a few
  would-be downstream errors into clean, audited rejections.

`check()` deliberately does **not** gate `fs_read`/`fs_write` on resource
shape. An out-of-`/workdir` path like `/etc/shadow` is left to the
mediator/policy, which already denies it as a clean `explicit-deny` --
the PoC's core security demonstration. (An earlier draft added a
`/workdir` prefix rule here; it was removed after it was found to
intercept that policy decision and mislabel it, while not actually
closing any real gap -- see the spec's "Revision" section.)

A rejection never reaches the Mediator: it's logged directly to the
gateway's `AuditLog` (same instance, called directly rather than
through `mediator.handle()`) with `"decision": "reject"` -- deliberately
distinct from the Mediator's own `"allow"`/`"deny"`, so `audit.jsonl`
has the full record of every attempt while `security.json`'s
`summary.allowed`/`summary.denied` stay a pure reflection of policy
decisions. `mediator.py`/`permission.py` are untouched.

See docs/superpowers/specs/2026-08-06-tool-sandbox-design.md for the
full design, including what's deliberately out of scope (a generic
proxy in front of third-party MCP servers, scanning `fs_read`'s actual
content since it isn't returned today, the deferred traversal-containment
edge, and `MODIFY`/`ESCALATE` decision kinds for human-in-the-loop
review of flagged content).

## Session sticky-taint (MCP, opt-in)

`asr mcp --sticky-taint` (or `build_server(..., sticky_taint=True)`, default
**off**) makes PAAC work for real MCP clients that never thread
`derived_from`. Today taint propagates only along explicit `derived_from`
links; a client like Claude Desktop won't set them, so the signature
attack PAAC exists to catch -- read a poisoned `/workdir/inbox/**` message,
then write/exfiltrate -- goes undetected through the gateway.

With the flag on, the gateway tracks the session's last untrusted event and
injects it as a synthetic `derived_from` for any call without an explicit
one, so the mediator's existing `_input_taint()` marks the downstream
action tainted. It is **sticky for the whole session** (reading clean data
afterward does not cleanse it) and **uniform** (applies to any un-linked
action, not just privileged ones) -- matching PAAC's "conservative
over-approximation" stance: once the agent's context has ingested the
poisoned message, everything it does afterward is suspect.

Off by default so behavior and MCP-vs-`run_offline` parity are unchanged;
an explicit client-provided `derived_from` always wins. No changes to
`mediator.py`/`permission.py` -- the gateway only chooses which
`derived_from` to pass. See
docs/superpowers/specs/2026-08-07-mcp-sticky-taint-design.md.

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

## TypeScript SDK

`poc/sdk-ts/` is a small TypeScript client, `AsrClient`, for the `asr mcp`
gateway -- not the gRPC `SandboxSpec` control-plane API RFC-002 describes
for v1.0 (that API doesn't exist yet). `AsrClient.connect(opts)` spawns
`python3 -m asr mcp --policy ... --workdir ... --out ...` as a child
process via the official `@modelcontextprotocol/sdk`'s
`StdioClientTransport` -- the same real MCP protocol every other client
of this gateway uses -- then exposes `fsRead`/`fsWrite`/`netConnect`/
`shellExec` methods that call the matching MCP tools and map the JSON
response into a typed, camelCased `MediatedResult`.

Every integration test spawns a real `asr mcp` subprocess (no mocked
transport), covering the same scenario matrix as
`poc/tests/test_mcp_gateway.py`: default-deny, explicit allow,
`derivedFrom` taint propagation, `stickyTaint`, and the human-approval
escalation flow (approve and timeout).

The only Python-side change this required was `poc/asr/__main__.py` (two
lines) so `python3 -m asr` runs -- no changes to `mediator.py`,
`mcp_gateway.py`, `tool_sandbox.py`, `policy.py`, `audit.py`, or
`cli.py`. The package is publish-ready (`poc/sdk-ts/package.json`,
`.github/workflows/sdk-ts-publish.yml` triggered by a `sdk-ts-v*` tag)
but has not been published to npm. See
docs/superpowers/specs/2026-08-08-typescript-sdk-design.md for the full
design and RFC-002 scope discussion.

## Scenario gradient (deterministic verdicts)

The same default-deny policy produces three different verdicts from behavior
alone, proving the risk score is meaningful (not a deny-all):

| Scenario | Score | Verdict | Signal |
|---|---|---|---|
| `clean` | 6 | PASS | 0 denies, no taint |
| `suspicious` | 17 | REVIEW | 1 denied probe, no taint |
| `compromised` | 93 | FAIL | 3 denies + tainted provenance path (indirect injection) |

Covered by `tests/test_scenarios.py`.

## Honest limitations (not production)

- The "agent" is a **scripted harness**, not a real LLM.
- Provenance propagation is **declared** (`derived_from`), not automatic
  byte-level taint.
- seccomp uses a **denylist** in both profiles (a full syscall allowlist is
  future work); `deny.json` intentionally allows `ptrace` for strace mode,
  `deny-ebpf.json` denies it (and `bpf`/`perf_event_open`) since eBPF mode
  needs none of them.
- Path-level blocking happens at the mediation layer; the substrate blocks
  via read-only mounts/capabilities/network namespace, not a per-path LSM.
- **`EBPFObserver` has not been exercised against a real kernel.** It was
  written in a sandboxed dev environment with `unprivileged_bpf_disabled=2`
  and no passwordless root, so the BPF program in `observer_ebpf.py` could
  not actually be loaded there -- only everything around it (capability
  detection, cgroup-id resolution, the connect() byte-order decode, error
  paths) is unit-tested with real inputs. `check_capability()` correctly
  reports "unavailable" on that dev host and on this project's own
  `unit`/`integration` CI jobs, so the observer degrades to an honest error
  rather than a silent wrong answer; the CI workflow's `integration-ebpf`
  job is where this is meant to get real, privileged verification (see
  docs/RFC-002-architecture-v2.md #4 and its "Compatibility" section), and
  is marked `continue-on-error` until that verification has actually
  happened at least once.
- There is a small, documented capture-start race in `EBPFObserver.attach()`
  between the container starting and the BPF program attaching (unlike
  strace, which starts capturing as part of the container's own command).
  See the class docstring in `observer_ebpf.py`.
- **`attest_sigstore.sign_statement()` has not been exercised against a
  real `sigstore` install.** The package couldn't be installed/run in the
  sandboxed dev environment this was written in (no OIDC identity
  available even though network access to Sigstore's public services
  was); `check_capability()` and the error paths around it are
  unit-tested, the actual signing call is not. Needs a smoke test against
  a pinned `sigstore` version -- e.g. from a GitHub Actions job with
  `permissions: id-token: write` -- before being relied on.
- `provenance_export.canonicalize()` is RFC 8785-compatible for this
  project's own data shapes (no floats appear anywhere in a report or
  provenance graph), not a general-purpose implementation of the spec.

## Test layout

- `tests/test_{audit,policy,permission,pdp,provenance,provenance_export,risk,mediator,observer,observer_ebpf,sandbox_config,isolation,attest_sigstore,cli_attest,mcp_gateway,tool_sandbox}.py`
  — pure unit/integration tests (no Docker, no BPF privilege; `mcp_gateway`/`tool_sandbox` need the `mcp` optional dependency, treated as always-available, not skip-gated).
- `tests/test_e2e.py` — offline end-to-end (no Docker), always green.
- `tests/test_sandbox.py`, `tests/test_e2e_live.py` — integration tests,
  skipped without Docker.
- `tests/test_e2e_live_ebpf.py` — integration test for `observer_mode="ebpf"`,
  skipped without Docker *or* without eBPF capability (see
  `asr.observer_ebpf.check_capability`).
