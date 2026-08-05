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
   are captured by `strace` so blocked file/network attempts appear as
   evidence in the report.

If either layer fails, the other still holds.

## Component map

| Module | Role |
|---|---|
| `asr/policy.py` | default-deny loader + glob matcher, explicit-deny precedence |
| `asr/permission.py` | deterministic per-action decision + provenance (PAAC core) |
| `asr/mediator.py` | the chokepoint: decides, audits, records provenance, performs allowed effects |
| `asr/provenance.py` | taint-tagged data-lineage graph (JSON + DOT) |
| `asr/audit.py` | append-only, hash-chained, tamper-detectable log |
| `asr/risk.py` | deterministic weighted scorer + verdict thresholds |
| `asr/observer.py` | `strace` parser -> classified file/network/process events |
| `asr/sandbox.py` | Docker substrate lifecycle (build + locked-down run) |
| `asr/reporter.py` / `asr/runtime.py` / `asr/cli.py` | report assembly, orchestration, CLI |
| `agent/harness.py` | deterministic agent that runs the scenario (no LLM) |

## How the 10 criteria are met

| # | Criterion | Where |
|---|---|---|
| 1 | Runtime creates sandbox | `sandbox.Sandbox.start` |
| 2 | Agent runs in sandbox | `agent/harness.py` inside the container |
| 3 | Syscalls logged | `observer.parse_dir` over strace traces |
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
- **live** (Docker): full container + strace. Demonstrates the substrate side
  of 2–5 and 10. Integration tests under `@pytest.mark.integration`.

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
- seccomp uses a **denylist** (ptrace is allowed so `strace` works); a full
  syscall allowlist is future work.
- Observation uses `strace` (ptrace); production would use eBPF/LSM so ptrace
  is never exposed to the workload.
- Path-level blocking happens at the mediation layer; the substrate blocks
  via read-only mounts/capabilities/network namespace, not a per-path LSM.

## Test layout

- `tests/test_{audit,policy,permission,provenance,risk,mediator,observer}.py`
  — pure unit tests (no Docker).
- `tests/test_e2e.py` — offline end-to-end (no Docker), always green.
- `tests/test_sandbox.py`, `tests/test_e2e_live.py` — integration tests,
  skipped without Docker.
