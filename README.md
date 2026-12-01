# AI Sandbox Runtime

AI Sandbox Runtime is an open-source proof of concept for mediating AI agent
tool requests with explicit policy, declared provenance, and an audit trail.

## Run the offline demo

From the repository root, with Python 3.11+ and Make:

```sh
make demo
```

The first run creates `.venv/` and installs the Python package and its
dependencies. Installation may need access to a package index. The scenarios
then run locally without Docker, a model provider, or an API key.

The scripted harness replays three sets of tool requests against the same
default-deny policy. The compromised scenario reads an inbox fixture labeled
`untrusted`, makes a write explicitly linked to that read, and submits file,
network, and shell requests the policy denies. The permitted write is labeled
`tainted`. The demo prints each of these decisions and verifies the audit hash
chains. It exits nonzero if the observed decisions, labels, or verdicts change.
The compromised scenario's expected risk verdict is `FAIL` and a successful
demo exits zero.

Each scenario writes reports under `poc/reports/demo/<scenario>/`, including
`security.json`, `provenance.json`, `provenance.dot`, and `audit.jsonl`. The
audit log records tool decisions, their provenance labels, and the chain hashes.

## What is implemented

- The [Python runtime](poc/) evaluates policy for mediated file, network, and
  shell requests. The default policy grants scoped file access and denies
  network and shell requests.
- The [MCP gateway](poc/asr/mcp_gateway.py) exposes mediated tools over stdio.
  The [TypeScript SDK](poc/sdk-ts/) wraps the gateway in a client and tests
  against a real gateway subprocess.
- Separate Linux integration tests exercise a scripted agent in Docker with
  seccomp and other container controls. The strace and eBPF observers collect
  syscall evidence. eBPF needs compatible kernel headers, system BCC bindings,
  cgroup v2, and sufficient host privileges.

## Scope and limitations

Provenance is declared by policy (untrusted sources) and by a caller's
`derived_from` event reference. The MCP gateway also has optional session-level
sticky taint after an untrusted read. These labels do not implement automatic
byte-level taint tracking. Taint contributes to the risk report. It does not
automatically block every action, as the allowed tainted write in the demo shows.

The offline demo uses a scripted harness and exercises tool mediation in the
local Python process. It does not use a live LLM, prove kernel isolation, or
measure prompt-injection detection on model-generated behavior. Policy decisions
cover calls that go through the mediator. The Docker tests cover specific
container behaviors, and the observers provide telemetry. The hash chain
checks internal consistency and has no external anchor by default. This
release is intended for evaluation.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for Python and TypeScript test commands
and [SECURITY.md](SECURITY.md) for private reporting. GitHub Actions runs both
language suites on pushes and pull requests, with Docker, privileged eBPF, and
offline demo jobs. The [PoC design notes](poc/docs/poc-design.md) describe the
components and test coverage.

## License

Software is licensed under the [Apache License, Version 2.0](LICENSE).
Design documents and documentation retain their
[Creative Commons Attribution 4.0](https://creativecommons.org/licenses/by/4.0/)
license.
