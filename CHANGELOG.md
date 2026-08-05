# Changelog

All notable changes to AI Sandbox Runtime are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Implements the first two items of RFC-002's sequencing
(docs/RFC-002-architecture-v2.md #14): separating observation from
enforcement (a production-path eBPF observer alongside the existing
strace observer, behind a shared interface), then defining the
isolation-backend interface the observer split was a prerequisite for.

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

### Test coverage
- 108 unit tests (was 71): observer protocol/StraceObserver, EBPFObserver's
  capability detection / cgroup resolution / event-decode logic (including
  the connect() network-byte-order round trip) with real bcc bindings where
  available, sandbox command construction for both observer modes, and
  IsolationBackend structural conformance.
- 9 integration tests (was 8): added `test_e2e_live_ebpf.py`, mirroring the
  strace live E2E test's assertions under `observer_mode="ebpf"` to prove
  behavioral parity.

### Known limitation
- `EBPFObserver`'s BPF program has not been loaded against a real kernel
  yet -- see poc/docs/poc-design.md's "Honest limitations" and the new
  `integration-ebpf` CI job (`continue-on-error` until it's been observed
  passing at least once). Everything around it (capability detection,
  cgroup-id resolution, decode logic) is tested with real inputs; the
  kernel-side tracepoint program itself is not.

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
