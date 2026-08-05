# Security Policy

AI Sandbox Runtime is a security project. We take vulnerabilities in the
runtime itself seriously and welcome responsible disclosure.

## Supported versions

Security fixes are applied to the latest released version. The PoC
(`v0.1.0-poc`) is a proof of concept for review and is **not** intended for
production use.

| Version | Supported |
|---------|-----------|
| latest  | yes       |
| `v0.1.0-poc` | design review only |

## Reporting a vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Instead, please report privately:

1. Open a private security advisory via GitHub's
   **Report a vulnerability** feature (Security tab → Advisories), **or**
2. Email the maintainers at `security@<project-domain>` with a description,
   reproduction steps, and impact assessment.

You will receive an acknowledgement within 72 hours. We will coordinate a fix
and disclosure timeline with you and credit responsible reporters.

## Scope

In scope: vulnerabilities in the runtime's mediation, policy, permission,
provenance, audit, or isolation-substrate code that allow an agent to exceed
its declared authority or to tamper with audit logs.

Out of scope (by design, documented in the threat model): defense against a
malicious host, host-kernel 0-days, and model alignment.

## Hardening status (PoC)

Known limitations that are **explicitly documented, not claimed as fixed**:

- The observer uses `strace`/ptrace. Production replaces it with eBPF/LSM and
  denies ptrace to the workload.
- seccomp uses a **denylist** (ptrace allowed for strace). A full syscall
  allowlist is planned.
- Provenance propagation is **declared** (`derived_from`), not automatic
  byte-level taint.
- Path-level blocking occurs at the mediation layer; the substrate blocks via
  read-only mounts, dropped capabilities, and a network namespace.
