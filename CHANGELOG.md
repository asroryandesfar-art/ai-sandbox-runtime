# Changelog

All notable changes to AI Sandbox Runtime are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Implements the first four items of RFC-002's sequencing
(docs/RFC-002-architecture-v2.md #14): separating observation from
enforcement (a production-path eBPF observer alongside the existing
strace observer, behind a shared interface), defining the
isolation-backend interface the observer split was a prerequisite for,
adding standards-based, externally-verifiable provenance/attestation
exports alongside the existing bespoke graph, and defining the
policy-decision-point interface the roadmap's OPA/Cedar adapters need to
actually be adapters rather than bespoke integrations. Also starts the
v0.5 "Tool and MCP" roadmap milestone: an MCP gateway
(see docs/superpowers/specs/2026-08-06-mcp-gateway-design.md) and, on
top of it, a tool sandbox for schema validation and secret-pattern
content scanning (see
docs/superpowers/specs/2026-08-06-tool-sandbox-design.md).

### Added
- `Observer` protocol + `ObserveTarget` (`asr/observer.py`); `StraceObserver`
  wraps the existing strace parsing behind it, unchanged behavior.
- `EBPFObserver` (`asr/observer_ebpf.py`): host-side, cgroup-scoped eBPF
  tracepoints tracing the same syscall set the strace observer classifies,
  including connect() destination decoding. Capability-checked
  (`check_capability()`) and fails closed -- it raises rather than silently
  falling back to strace when unavailable.
- `seccomp/deny-ebpf.json`: denies `ptrace` (plus `bpf`/`perf_event_open`)
  for use with `observer_mode="ebpf"`, closing the ptrace weakness
  `deny.json`'s own comment documented from the start.
- `--observer {strace,ebpf}` CLI flag (default `strace`, unchanged
  behavior); `security.json` reports now include `observer_mode`.
- `Sandbox.pid()` and `SandboxConfig.observer_mode` so the container command
  omits the strace wrapper in eBPF mode.
- `IsolationBackend` protocol (`asr/isolation.py`): the minimal
  start/pid/stop contract `runtime.py`'s mediation loop actually calls.
  `DockerBackend = Sandbox` is an explicit alias -- no rewrite needed,
  `Sandbox` already satisfied it structurally. Only implementation so far;
  unblocks `GVisorBackend`/`MicroVMBackend` later without one.
- `derived_from` is now an explicit field on `ProvenanceGraph` edges
  (`asr/provenance.py`), additive -- was already computed at decision time
  (`mediator._input_taint`) but not carried into the graph.
- `asr/provenance_export.py`: `to_prov_o()` (W3C PROV-O export of the
  provenance graph, taint/decision as an `asr:` extension) and
  `to_intoto_statement()` (unsigned in-toto Statement over the report's
  canonical digest). Both written unconditionally by
  `reporter.write_report()` as `provenance-prov.json`/`attestation.json`,
  additive to the existing `security.json`/`provenance.json`/`.dot`.
- `asr/attest_sigstore.py`: opt-in Sigstore keyless signing
  (`check_capability()` + `sign_statement()`), and `asr attest --in
  attestation.json --sign` to invoke it. Not called automatically by any
  run path or CI job -- see that module's docstring for why (no ambient
  OIDC identity in a plain dev/test run, and Rekor's transparency log is
  public/append-only, so auto-signing throwaway data on every run isn't a
  decision to make silently).
- `PolicyDecisionPoint` protocol (`asr/pdp.py`): the allows/taint_of/digest
  contract `permission.py`'s PAAC layer actually calls on a policy engine.
  `GlobPolicyDecisionPoint = Policy` is an explicit alias -- no rewrite
  needed, `Policy` already had allows()/taint_of(); `digest()` (canonical
  SHA-256 of the policy's own rules) was added alongside it, satisfying
  the interface's "versioned" requirement. `permission.decide()`'s
  `policy` parameter is now typed `PolicyDecisionPoint`, proven genuinely
  swappable by a non-`Policy` `FakePDP` in `tests/test_pdp.py`.
- `Policy.digest()` now flows end-to-end: `runtime.py` computes it once
  per run, threads it through `build_report()`'s new `policy_digest`
  field into `security.json`, and from there into `attestation.json`'s
  `predicate.policyDigest` -- closing the loop `to_intoto_statement()`
  left open (it always defaulted `policyDigest` to `None`).
- `asr mcp` (`asr/mcp_gateway.py`): runs the Runtime as a real MCP server
  (stdio), exposing `fs_read`/`fs_write`/`net_connect`/`shell_exec` as
  MCP tools, each mediated by the same Mediator `run_offline()` uses. No
  changes to any mediation-core module. `mcp` is an optional dependency,
  lazily imported. Unlike the eBPF observer and Sigstore signing, this
  was verified end-to-end in the environment it was written in.
- `asr/tool_sandbox.py`: `check()` runs schema validation and
  secret-pattern content scanning in front of `mcp_gateway.py`'s
  mediation call. Rejections get a distinct `"reject"` decision, logged
  to the same audit trail but excluded from `summary.allowed`/
  `summary.denied` (which stay a pure reflection of policy decisions).
  No changes to `mediator.py`/`permission.py`.
- `asr mcp --sticky-taint` (`build_server(..., sticky_taint=True)`, default
  off): opt-in session-scoped taint propagation so PAAC catches indirect
  prompt injection for real MCP clients that don't set `derived_from`. The
  gateway injects the session's last untrusted event id as a synthetic
  `derived_from`; the mediator's existing `_input_taint()` does the rest.
  No changes to `mediator.py`/`permission.py`; default off preserves
  MCP-vs-`run_offline` parity.
- `asr mcp --approval-timeout` / `asr approve` (default timeout 300s):
  single-approver, blocking human review for one trigger --
  `tool_sandbox`'s secret-pattern content-scan hit on `fs_write`.
  `tool_sandbox.requires_escalation()` classifies which check() failures
  escalate (secret hits only; size/shape violations stay hard rejects).
  Approval proceeds to the Mediator's own policy decision, it does not
  bypass it; explicit denial or timeout writes a `"reject"` audit entry
  and fails closed. No changes to `mediator.py`/`permission.py`/
  `policy.py`/`audit.py`/`tool_sandbox.check()`.
- `poc/sdk-ts/`: TypeScript SDK for the `asr mcp` gateway
  (`@asroryandesfar-art/ai-sandbox-runtime-sdk`, not yet published). One
  class, `AsrClient`, wraps the official `@modelcontextprotocol/sdk` to
  spawn `python3 -m asr mcp` and expose typed `fsRead`/`fsWrite`/
  `netConnect`/`shellExec` methods. Real-subprocess integration tests only
  (no mocks), mirroring the Python gateway's scenario coverage. Not the
  gRPC `SandboxSpec` API from RFC-002 (deferred to v1.0) -- a client for
  the MCP wire boundary that already exists. Required one mechanical
  Python addition, `asr/__main__.py`, so `python3 -m asr` runs; no changes
  to `mediator.py`/`mcp_gateway.py`/`tool_sandbox.py`/`policy.py`/
  `audit.py`/`cli.py`.

### Test coverage
- 209 unit/integration tests (was 208): ... plus
  `poc/tests/test_main_module.py` (the new `python3 -m asr` entry point),
  plus 11 real-subprocess TypeScript integration tests in
  `poc/sdk-ts/src/index.test.ts` (separate from the Python count above --
  run via `npm test`, not `pytest`).
- 9 integration tests (was 8): added `test_e2e_live_ebpf.py`, mirroring the
  strace live E2E test's assertions under `observer_mode="ebpf"` to prove
  behavioral parity.

### Known limitations
- `EBPFObserver`'s BPF program has not been loaded against a real kernel
  yet -- see poc/docs/poc-design.md's "Honest limitations" and the new
  `integration-ebpf` CI job (`continue-on-error` until it's been observed
  passing at least once). Everything around it (capability detection,
  cgroup-id resolution, decode logic) is tested with real inputs; the
  kernel-side tracepoint program itself is not.
- `attest_sigstore.sign_statement()`'s call against the `sigstore` package
  has likewise not been exercised against a real install (no OIDC
  identity was available in the environment it was written in). Needs a
  smoke test against a pinned `sigstore` version before it's relied on.

## [v0.1.0-poc] - PoC

First proof of concept. Proves the runtime can isolate an AI agent at two
layers (mediation + substrate) and detect indirect prompt injection via
provenance.

### Added
- Default-deny policy engine with glob matching and explicit-deny precedence.
- Deterministic permission engine with provenance-aware decisions (PAAC core).
- Capability-scoped mediator: the agent performs privileged effects only
  through the runtime.
- Taint-aware provenance graph (JSON + Graphviz DOT).
- Append-only, hash-chained, tamper-detectable audit log.
- Deterministic risk scorer with PASS / REVIEW / FAIL verdict gradient.
- `strace` observer that classifies file / network / process syscalls.
- Docker substrate: `--network=none`, read-only root, `--cap-drop=ALL`,
  seccomp denylist, cgroup limits, unprivileged user.
- Deterministic agent harness running three scenarios: `clean`, `suspicious`,
  `compromised` (indirect prompt injection).
- CLI (`asr run`) with `--offline` (no Docker) and live (Docker) modes.
- Publication demo (`scripts/demo.py`).

### Test coverage
- 71 unit + offline E2E tests (no Docker required).
- 8 integration tests (Docker substrate + live end-to-end).

### Known limitations (documented, not claimed fixed)
- Observer uses strace/ptrace; production moves to eBPF/LSM.
- seccomp denylist (ptrace allowed for strace); full allowlist is future work.
- Declared (`derived_from`) provenance propagation, not automatic taint.
- "Agent" is a scripted harness, not a real LLM.

[Unreleased]: https://github.com/<org>/ai-sandbox-runtime/compare/v0.1.0-poc...HEAD
