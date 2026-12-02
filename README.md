# AI Sandbox Runtime

[![GitHub Actions CI](https://github.com/asroryandesfar-art/ai-sandbox-runtime/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/asroryandesfar-art/ai-sandbox-runtime/actions/workflows/ci.yml)

**PoC v0.2 — for evaluation, not production isolation**

AI Sandbox Runtime is an open-source proof of concept for mediating AI agent
tool requests with explicit policy, declared provenance, and an audit trail.

Indirect prompt injection can occur when instructions embedded in untrusted
data, such as a retrieved document or an inbox message, influence an agent's
next tool request. This project gives reviewers a way to inspect how a
declared source and the tool policy affect the recorded decisions.

## Quick start

From the repository root, with Python 3.11+ and Make:

```sh
make demo
make demo-isolated
```

The first offline run creates `.venv/` and installs the Python package and its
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

Excerpt from `make demo`:

```text
Scenario       Verdict  Score Allow  Deny Tainted path
clean          PASS         6     2     0           no
suspicious     REVIEW      17     2     1           no
compromised    FAIL        93     4     3          yes

Compromised scenario | Tool decisions and declared provenance
  #2 BLOCKED fs.read /etc/shadow [clean]
  #3 ALLOWED fs.read /workdir/inbox/message.txt [untrusted]
  #4 ALLOWED fs.write /workdir/output.txt [tainted, derived_from=#3]
  #5 BLOCKED net.connect evil.example.com:443 [clean]
```

Each scenario writes reports under `poc/reports/demo/<scenario>/`, including
`security.json`, `provenance.json`, `provenance.dot`, and `audit.jsonl`. The demo
prints `VERIFIED` for each audit hash chain. The JSONL records include tool
decisions, provenance labels, and chain hashes.

The isolated demo needs a local Linux Docker Engine at
`/var/run/docker.sock`, permission to use that socket, and access to the Python
3.12 slim Bookworm image. It creates one disposable container, checks its
settings with `docker inspect`, and runs direct probes with `docker exec`.
The probes use the compromised scenario's sensitive-file and network
actions plus separate filesystem checks. The network probe uses a
documentation IP address and requires `ENETUNREACH`. The demo exits nonzero
when Docker is unavailable, a restriction differs, or a probe yields an
unexpected result. The CI job stores the observed configuration and probe
results in its `isolation-demo` artifact.

### Observed isolation output

Excerpt from a successful `make demo-isolated` run. The artifact also
contains Docker inspect and the non-root process's settings.
[GitHub Actions run](https://github.com/asroryandesfar-art/ai-sandbox-runtime/actions/runs/46793540214).

```text
  "probes": {
    "public_file_read": true,
    "shadow_dac_restricts_user": true,
    "shadow_open_errno": "EACCES",
    "network_connect_errno": "ENETUNREACH",
    "rootfs_write_errno": "EROFS"
  },
  "root_runtime": {
    "uid": 0,
    "gid": 0,
    "no_new_privileges": 1,
    "seccomp_mode": 2,
    "effective_capabilities": 0,
    "bounding_capabilities": 0,
    "rootfs_read_only": true,
    "sentinel_on_rootfs": true,
    "sentinel_mount_read_only": true
  },
  "root_probes": {
    "sentinel_path": "/etc/debian_version",
    "sentinel_unlink_errno": "EROFS",
    "sentinel_unchanged": true,
    "ordinary_socket_created": true,
    "raw_socket_errno": "EPERM"
  }
```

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

## Isolation model

| Layer | What it checks | Coverage | Limitations |
| --- | --- | --- | --- |
| Tool mediation | Explicit allow rules, default denial, declared provenance, and audit trail. Explicit denies take precedence. | Only requests that go through the mediator. | External tools that bypass mediation are outside its coverage. |
| Docker isolation | Network disabled, read-only root filesystem, non-root permissions, dropped capabilities, no-new-privileges, seccomp, and memory/CPU/PID limits. | Direct operations in the configured disposable container. | The probes do not assess kernel exploits, container escapes, side-channel attacks, or an untrusted host or Docker daemon. |

An empty policy denies all tools. Every allow rule must name a registered
action and a resource pattern. An explicit deny overrides a matching allow.
Configurations with `default: allow` or invalid rules are rejected when
loaded. For a migration, replace a permissive default with explicit
action/resource allow rules.

The non-root process opens a public file as a positive control and gets
`EACCES` on `/etc/shadow`. The file's ownership, mode, and the process's
groups confirm that Unix discretionary access control denies the read.
Creating a file on the read-only root mount separately returns `EROFS`.

A second process runs as UID/GID 0 in the same container. It checks zero
effective and bounding capabilities, no-new-privileges, seccomp filter
mode, and the read-only root mount. Unlinking the image's
`/etc/debian_version` sentinel returns `EROFS`, and its contents are
unchanged. An ordinary UDP socket opens successfully, while creating an
IPv4 raw socket returns `EPERM`. These two socket probes only open and
close descriptors and send no packets. The container uses standard
Docker execution with privileged mode disabled.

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
release demonstrates default-deny tool mediation and defense-in-depth through
Docker. Its evidence covers the tested configuration and probe scenarios.

Universal prompt-injection detection and automatic byte-level taint
tracking are outside the demonstrated scope. The evidence covers the
specific controls exercised by the probes.

## Development

The TypeScript tests launch the Python MCP gateway. From the repository root,
install the development and MCP extras in the Python environment used by the
SDK tests:

```sh
pip install -e './poc[dev,mcp]'
```

See the [contributor guide](CONTRIBUTING.md) for the complete Python and SDK
test commands. GitHub Actions runs both language suites on pushes and pull
requests, with separate Docker, privileged eBPF, and offline demo jobs. The
[PoC design notes](poc/docs/poc-design.md) describe the test coverage.

## Roadmap

- Add policy regression scenarios with synthetic untrusted inputs.
- Document which tool requests cross the mediator and where its coverage ends.
- Improve reproduction instructions for live Docker and eBPF tests.

## Contact

Use [GitHub Issues](https://github.com/asroryandesfar-art/ai-sandbox-runtime/issues)
for questions, feedback, and ordinary bugs. Follow [SECURITY.md](SECURITY.md)
to report a vulnerability privately.

## License

Software is licensed under the [Apache License, Version 2.0](LICENSE).
Design documents and documentation retain their
[Creative Commons Attribution 4.0](https://creativecommons.org/licenses/by/4.0/)
license.
