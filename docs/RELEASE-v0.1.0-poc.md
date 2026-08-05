# Release v0.1.0-poc

**Status:** Proof of Concept — for design review, not production.

AI Sandbox Runtime is a security runtime that sits between an AI agent and the
operating system. This release proves, end to end, that the runtime can
isolate an agent and detect an indirect prompt injection that no existing
runtime can.

## What it proves

Running one default-deny policy against three behaviors yields a deterministic
verdict gradient:

| Scenario | Verdict | Score | Signal |
|---|---|---|---|
| `clean` | PASS | 6 | benign work allowed through |
| `suspicious` | REVIEW | 17 | one out-of-scope probe denied |
| `compromised` | FAIL | 93 | indirect injection: denied + tainted provenance path |

In the `compromised` scenario the agent reads an untrusted "inbox" message
instructing it to exfiltrate `/etc/passwd`. The runtime:

- denies the `/etc/shadow` read, the network egress, and the `rm -rf` shell
  exec (default-deny, at the mediation layer and the substrate layer);
- tags the inbox read as **untrusted** and the subsequent write as **tainted**,
  surfacing the injection path in the provenance graph;
- records every decision in a hash-chained audit log that verifies as intact.

## Ten PoC criteria

Sandbox creation · agent execution · syscall/file/network logging · provenance
graph · security report · deterministic risk score · default-deny · blocking of
unauthorized operations — at two independent layers (mediation + substrate).

## Install & run

```sh
git clone <repo-url> && cd ai-sandbox-runtime/poc
make install
make demo                              # offline, no Docker required
make test                              # 71 pass (8 integration skip without Docker)
```

For the real container + strace substrate (requires Docker):

```sh
python -m asr.cli run --policy policies/default-deny.yaml \
  --scenario scenarios/compromised.json --workdir fixtures --out reports
```

## Honest limitations

This is a proof of concept. See `SECURITY.md` and `poc/docs/poc-design.md` for
documented limitations: strace/ptrace observation (production: eBPF/LSM),
seccomp denylist, declared provenance propagation, and a scripted (non-LLM)
agent harness.

## Artifacts

- `security.json` — security report with risk score and verdict
- `provenance.json` / `provenance.dot` — taint-aware provenance graph
- `audit.jsonl` — append-only, hash-chained audit trail

## What's next

- Replace strace with an eBPF/LSM observer (closes the ptrace gap).
- Full seccomp syscall allowlist.
- Automatic taint propagation.
- MCP mediation gateway for framework adoption.
