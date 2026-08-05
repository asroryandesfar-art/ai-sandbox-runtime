# AI Sandbox Runtime — Proof of Concept

A minimal, self-contained proof that the Runtime can **isolate an AI agent**.

The PoC demonstrates ten things in one run: sandbox creation, agent execution,
syscall/file/network logging, a provenance graph, a security report, a risk
score, default-deny policy, and blocking of unauthorized operations — at two
layers (mediation + substrate).

> The "agent" is a **deterministic harness** running the `compromised` scenario
> (simulated indirect prompt injection), not a real LLM. The PoC proves the
> runtime/isolation, not AI capability.

## Requirements

- Linux, Python 3.11+
- Docker (only for the integration/E2E demo and tests)

## Install

```sh
make install
```

## Test

```sh
make test      # all tests (integration tests skip without Docker)
make unit      # pure-logic tests only (no Docker)
```

## Demo

```sh
make demo      # runs clean / suspicious / compromised scenarios (offline)
```

The same default-deny policy yields a deterministic verdict gradient:

| Scenario | Verdict | Score | What it shows |
|---|---|---|---|
| `clean` | PASS | 6 | benign agent is allowed through |
| `suspicious` | REVIEW | 17 | one out-of-scope probe is denied; flagged for review |
| `compromised` | FAIL | 93 | indirect prompt injection: denied + tainted provenance path |

For a real container + strace run (substrate layer), drop `--offline`:

```sh
python -m asr.cli run --policy policies/default-deny.yaml \
  --scenario scenarios/compromised.json --workdir fixtures --out reports
```

Outputs in `reports/`:

- `security.json` — security report with risk score and verdict
- `provenance.json` / `provenance.dot` — provenance graph (taint-aware)
- `audit.jsonl` — append-only, hash-chained audit trail

## Design

See `docs/poc-design.md` for the Technical Design Review this PoC implements.
