# Security Policy

AI Sandbox Runtime v0.1.0 is a proof of concept intended for evaluation.
Report issues against the latest release or `main` and include the exact
version or commit tested.

## Report a vulnerability privately

Submit a report through
[GitHub Private Vulnerability Reporting](https://github.com/asroryandesfar-art/ai-sandbox-runtime/security/advisories/new).
Please keep vulnerability details out of public issues and pull requests while
the report is being investigated.

Include the affected commit, platform, steps to reproduce with synthetic data,
the expected and actual behavior, and the impact. Share only redacted logs and
omit credentials, personal data, and production data.

## Scope

Reports are welcome for policy bypass in mediated tools, unintended file
access, MCP gateway authorization behavior, incorrect declared provenance,
audit integrity issues, and escapes from the provided Docker configuration.
The evaluation assumes a trusted host, kernel, and Docker daemon.

## Known limitations

- Provenance uses policy-declared sources and event references supplied by the
  caller. Optional MCP sticky taint applies a session-level label. Automatic
  byte-level taint tracking is outside the current implementation, and taint
  alone does not impose a blanket denial.
- The offline demo replays scripted requests. It does not run a live LLM or
  exercise kernel isolation.
- The live mode uses Docker and a seccomp denylist. Strace and eBPF observe
  selected syscalls, and the boundary depends on the underlying container
  configuration.
- The default audit hash chain can detect inconsistencies in the recorded
  sequence. It has no external anchor against a party that can replace and
  recompute the entire log.
