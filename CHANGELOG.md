# Changelog

All notable changes to AI Sandbox Runtime are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
