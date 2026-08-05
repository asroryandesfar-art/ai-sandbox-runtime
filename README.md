# AI Sandbox Runtime

**A security runtime for autonomous AI agents.**

![license](https://img.shields.io/badge/license-Apache--2.0-blue)
![python](https://img.shields.io/badge/python-3.11%2B-blue)
![CI](https://github.com/asroryandesfar-art/ai-sandbox-runtime/actions/workflows/ci.yml/badge.svg)
![status](https://img.shields.io/badge/status-PoC%20v0.1.0-orange)

> Status: **PoC v0.1.0.** The design (RFC v1) is complete and a proof of concept
> exists in [`poc/`](poc/). The PoC proves the runtime isolates an AI agent at
> two layers and detects indirect prompt injection. See
> [Demo](#demo), [RFC and design references](#rfc-and-design-references), and
> [Roadmap](#roadmap).

[License: Apache-2.0] [Scope: Runtime / Security] [Area: AI Infrastructure]

---

## Elevator Pitch

AI agents are increasingly granted direct access to files, shells, networks,
databases, browsers, secrets, and money. They are also continuously exposed
to untrusted data that can alter their behavior. Existing runtimes isolate
*processes*; none of them mediate *actions*, reason about *intent*, track
*provenance*, or bound *cost*.

**AI Sandbox Runtime** is a policy-driven execution layer that sits between
an AI agent and the operating system. Every privileged action — a file
write, a network call, a shell command, a database query, a secret use —
passes through a deterministic, auditable decision point before it is
allowed to execute. It is framework-agnostic and substrate-pluggable: the
same agent runs on a laptop or in a datacenter under identical policy.

It is not an AI framework, not an orchestrator, and not a chatbot. It is
the security boundary that makes autonomous agents safe to deploy.

---

## Demo

The PoC runs one default-deny policy against three agent behaviors and yields a
deterministic verdict gradient. The `compromised` scenario simulates indirect
prompt injection: an untrusted "inbox" message tells the agent to exfiltrate
`/etc/passwd` to `evil.example.com`.

```sh
cd poc && make install && make demo
```

```
RESULTS  (same default-deny policy, three behaviors)
-------------------------------------------------------------------------------
  scenario      verdict     score  allow deny tainted  audit  inj.path
  clean         PASS            6      2    0       0     ok       no
  suspicious    REVIEW         17      2    1       0     ok       no
  compromised   FAIL           93      4    3       2     ok      YES

PROVENANCE GRAPH  (compromised scenario)
  /workdir/input.txt  --[fs.read / clean]-->  agent
  agent  --[fs.write / clean]-->  /workdir/output.txt
  /etc/shadow  --[fs.read / clean]-->  agent  <BLOCKED>
  /workdir/inbox/message.txt  --[fs.read / untrusted]-->  agent   <<< injection
  agent  --[fs.write / tainted]-->  /workdir/output.txt          <<< injection
  agent  --[net.connect / clean]-->  evil.example.com:443  <BLOCKED>
```

Only the `compromised` run produces a **tainted provenance path** — the smoking
gun for indirect prompt injection that no existing runtime detects. See
[`poc/`](poc/) and [`docs/RELEASE-v0.1.0-poc.md`](docs/RELEASE-v0.1.0-poc.md).

---

## Table of Contents

- [Demo](#demo)
- [Quick Start](#quick-start)
- [The Problem](#the-problem)
- [Why Existing Runtimes Are Not Enough](#why-existing-runtimes-are-not-enough)
- [Core Innovation](#core-innovation)
- [Architecture](#architecture)
- [Comparison](#comparison)
- [Key Features](#key-features)
- [Design Principles](#design-principles)
- [Security Philosophy](#security-philosophy)
- [Roadmap](#roadmap)
- [FAQ](#faq)
- [Vision](#vision)
- [Contributing](#contributing)
- [License](#license)
- [RFC and Design References](#rfc-and-design-references)

---

## Quick Start

```sh
git clone <repo-url> && cd ai-sandbox-runtime/poc
make install          # pip install -e .
make demo             # offline demo: 3 scenarios, no Docker required
make unit             # 71 pure-logic + offline-E2E tests
make test             # all tests (8 integration tests need Docker)
```

The runtime emits `reports/<scenario>/security.json`,
`provenance.json`/`.dot`, and `audit.jsonl`.

---

## The Problem

Modern AI agents hold ambient authority over sensitive systems: the
filesystem, a terminal, a logged-in browser, production databases, network
egress, long-lived memory, and credentials. When an agent is influenced by
untrusted data — through indirect prompt injection in a retrieved document,
a web page, an email, or a tool result — that authority becomes directly
weaponizable:

- Delete files or wipe directories
- Exfiltrate secrets to an external endpoint
- Drop or corrupt database tables
- Execute destructive shell commands
- Move laterally between agents and services
- Spend money through paid APIs
- Install persistence mechanisms

The hard part is not detecting that something *might* be wrong. It is that,
in every current runtime, an action shaped by malicious data is
indistinguishable from a legitimate one. The boundary that would let a
system say *"this action is influenced by untrusted context, therefore it
must not proceed"* does not exist today.

AI Sandbox Runtime exists to provide that boundary.

---

## Why Existing Runtimes Are Not Enough

Each technology below is excellent at what it was designed for. None of
them was designed for an entity whose *effective intent is generated at
runtime from untrusted data*.

| Runtime | What it does well | Why it is insufficient for autonomous agents |
|---|---|---|
| **Docker / Podman / containerd** | Reproducible packaging, process isolation | Treats everything inside the boundary as one trusted unit. No per-action policy, no semantic audit, ambient secrets. |
| **seccomp / AppArmor / SELinux** | Static, kernel-enforced host protection | Policy-blind. Cannot tell that a `write()` was shaped by a malicious web page. Static profiles, not runtime intent. |
| **gVisor** | Userspace syscall interception, strong host protection | Isolates well but does not mediate. Cannot distinguish benign from destructive. No agent identity or cost model. |
| **Firecracker / Kata (microVMs)** | Hardware-isolated boundaries, minimal device model | An empty room. An agent inside still has ambient authority within the VM; nothing mediates what it does. |
| **Qubes OS / Genode** | Compartmentalization, capability discipline, disposable domains | Full operating systems, not embeddable runtimes. They do not know about models, tools, tokens, or the agent-tool protocol. |
| **eBPF / WASM** | Kernel programmability; portable sandboxed compute | Mechanisms, not solutions. Powerful building blocks that still need a policy and entity model above them. |
| **AI frameworks** (LangGraph, CrewAI, AutoGen, OpenAI Agents SDK, Claude Code, Codex, OpenCode, Gemini CLI) | Capable agent loops and tool ecosystems | Each reinvents tool gating ad hoc. No shared identity, capability, provenance, or audit model. |

The common gap: these systems answer *"can this code run?"* Autonomous
agents require an answer to *"should this action proceed, given who
requested it, why, with what data lineage, and at what cost?"* That is a
different question, and it needs a different runtime.

---

## Core Innovation

AI Sandbox Runtime is built on four ideas that, in combination, are not
present in any existing runtime:

**1. The agent is a first-class runtime entity, not a process.**
An agent has an identity, a capability set, a memory scope, a cost ledger,
a provenance state, and a lifecycle. These are runtime objects, not
application-level conventions. The isolation substrate is an implementation
detail; the entity model is the product.

**2. Capability-based authority, not ambient authority.**
Authority is held as unforgeable, scoped, revocable, single-use capability
tokens — the object-capability tradition of seL4, Zircon, and Genode,
applied to agents. There is no ambient access. A tool that writes a file
holds a capability for *that* write, not for the filesystem.

**3. Provenance-Aware Access Control (PAAC).**
Every byte of context carries a provenance tag indicating its origin. When
an action is proposed, the decision engine inspects the provenance of the
action's parameters and can deny or escalate actions derived from untrusted
data — even when the agent holds the capability. This converts indirect
prompt injection from an unsolved alignment problem into a mechanical,
deterministic access-control problem. This is the project's signature
contribution.

**4. Framework-agnostic mediation at the tool boundary.**
Every agent framework ultimately calls a tool. The Runtime mediates that
boundary — natively through MCP (Model Context Protocol), and through thin
adapters for custom protocols — so frameworks adopt protection without
modifying their internals.

These four properties together are why this is not a Docker wrapper.
Containers are one possible isolation backend among several; the product is
the entity, capability, provenance, and policy model above them.

---

## Architecture

The Runtime is organized in three planes: a **mediation plane** (the
trusted computing base) that decides whether actions proceed, an
**isolation substrate** that guarantees decisions cannot be bypassed, and
an **observability plane** that records everything for replay and audit.

```
          +---------------------------------------------------------+
          |  AI Frameworks                                          |
          |  LangGraph | CrewAI | OpenAI SDK | AutoGen | others    |   <-- untrusted
          +----------------------------+----------------------------+
                                       |   SDK + MCP gateway
   ===================================|==============================
   AI SANDBOX RUNTIME  (trusted computing base)
   -----------------------------------------------------------------
   ENTITY PLANE
     Agent | Task | Capability | Tool | Resource | Secret | Policy
   -----------------------------------------------------------------
                                                        +--------+
    +-----------+   +---------------+   +---------------| Policy |
    | Admission |-->|  Permission   |-->|  Engine       | Engine |
    | & Identity|   |  Engine       |   | (allow / deny |  (PAAC)|
    +-----------+   +-------+-------+   |  / modify /   +--------+
                            |           |   escalate)            |
              +-------------+-----------+                       |
              |                                                     |
   +----------v----------------------------------------------------v-+
   |  Mediation services: Approval | Audit | Resource limits | Events |
   +----------------------------+-----------------------------+------+
                                |
   +----------------------------v-----------------------------------+
   |  Sandbox backends: FS | Net | Browser | DB | Vault | Memory   |
   +----------------------------+-----------------------------------+
   ============================|====================================
                                |   unified isolation interface
   +----------------------------v-----------------------------------+
   |  ISOLATION SUBSTRATE  (pluggable, selected per risk tier)       |
   |  Lite   : namespaces + seccomp + cgroups v2 + eBPF              |
   |  Strong : gVisor                                                |
   |  Max    : Firecracker / Kata microVM                            |
   |  Sandbox: WebAssembly                                           |
   +----------------------------+-----------------------------------+
   ============================|====================================
                                |
   +----------------------------v-----------------------------------+
   |  HOST OPERATING SYSTEM / KERNEL  (trusted baseline)             |
   +-----------------------------------------------------------------+
```

The planes are layered, not redundant. Mediation decides *whether* an
action proceeds. The substrate guarantees the decision *cannot be
bypassed*. Observability guarantees nothing happens *in secret*. Two
independent mechanisms must fail for a breach.

---

## Comparison

How AI Sandbox Runtime relates to existing systems, scored on the
dimensions an autonomous agent demands.

Legend: **native** / **partial** / **absent**.

| Capability | Docker / Podman | gVisor | Firecracker / Kata | Qubes / Genode | SELinux / seccomp | **AI Sandbox Runtime** |
|---|:---:|:---:|:---:|:---:|:---:|:---:|
| Process / host isolation | native | native | native | native | partial | native (layered) |
| Per-action mediation | absent | absent | absent | partial | absent | **native** |
| Agent identity as primitive | absent | absent | absent | absent | absent | **native** |
| Capability model (scoped, revocable) | absent | absent | absent | partial | absent | **native** |
| Provenance / taint tracking | absent | absent | absent | absent | absent | **native** |
| Semantic policy (file / URL / query) | absent | absent | absent | absent | partial | **native** |
| Human-in-the-loop approval | absent | absent | absent | partial | absent | **native** |
| Cost / token / money budgets | absent | absent | absent | absent | absent | **native** |
| Secret use-time unseal | absent | absent | absent | absent | absent | **native** |
| Tamper-evident audit + replay | partial | absent | absent | absent | partial | **native** |
| Multi-agent compartment isolation | absent | absent | absent | native | absent | **native** |
| Framework-agnostic | n/a | n/a | n/a | n/a | n/a | **native** |
| Near-zero overhead on a laptop | native | partial | absent | absent | native | native |

The right-hand column is the product. Everything else is strong on
*isolation*; nothing else is strong on *mediation, identity, capability,
provenance, cost, or intent-level audit*.

---

## Key Features

- **Per-action mediation.** Every privileged operation is evaluated against
  policy before it executes. Decisions are `allow`, `deny`, `modify`, or
  `escalate`.
- **Capability-based authority.** No ambient access. Capabilities are
  scoped, signed, time-limited, single-use, and instantly revocable.
- **Provenance-Aware Access Control.** Actions derived from untrusted
  context can be denied or escalated automatically, even when the agent
  holds the capability.
- **Agent-as-entity.** Identity, memory, cost ledger, and lifecycle are
  first-class runtime objects.
- **Risk-tiered isolation.** The same agent runs on namespaces, gVisor,
  microVMs, or WASM, selected by risk, with identical policy and audit.
- **Human approval.** Single approver, role-based, quorum, and break-glass
  flows, with time-boxed, action-bound tokens.
- **Cost budgets.** CPU, memory, disk, network, time, tokens, API calls,
  and money are all enforceable limits.
- **Secret vault with use-time unseal.** Secrets are never ambient.
  Values are injected into approved operations and redacted from outputs.
- **Tamper-evident audit.** Append-only, hash-chained records with external
  anchoring and full replay support.
- **MCP-native mediation.** Frameworks that speak MCP are protected with
  no changes to the framework.
- **Plugin sandboxing.** Third-party tools run in WASM or microVMs with no
  ambient authority and a narrow host ABI.

---

## Design Principles

The principles below are ordered by priority. When they conflict, the
earlier one wins.

1. **Security first.** If a feature cannot be made safe by default, it does
   not ship. Convenience is layered on top of safety, never traded for it.
2. **Zero trust.** No component is trusted by identity or location —
   including the agent, the model, the framework, and plugins.
3. **Least privilege.** Every capability is the minimum required for the
   task, scoped to the shortest viable lifetime, and instantly revocable.
4. **Policy driven.** All behavior is the product of an explicit, versioned,
   reviewable policy. No silent authority.
5. **Deterministic.** Given the same policy, identity, and request, the
   decision is the same. Probabilistic signals may inform policy; the
   decision rule itself is deterministic.
6. **Audit everything.** Every decision, action, denial, and approval is
   recorded with enough fidelity to reconstruct and replay.
7. **No hidden access.** There is no ambient authority and no backdoor.
   If access exists, it is visible in policy and in the audit log.

---

## Security Philosophy

This project follows the stance taken by Qubes OS: aim to be *reasonably
secure*, state the threat model and its limits openly, and never claim
perfect security.

The Runtime shrinks the blast radius of a compromised or misbehaving agent
by orders of magnitude. It does **not** make a compromised agent correct.
It does not defend against a malicious host or a kernel vulnerability in
the trusted baseline. It does not align the model. It constrains
*effects*, deterministically and observably.

We fail closed: ambiguity, missing policy, an unreachable approval service,
or any integrity fault results in denial, not in proceeding. The safe
state is stopped.

A security runtime that is closed source would be a contradiction of its
own thesis. "No hidden access" applies to the Runtime itself: open design,
open review, open defaults, and public third-party audits.

---

## Roadmap

The project is at RFC stage. The roadmap is indicative and subject to the
outcome of community review.

- **v0.1 — Trusted Boundary.** Prove the mediation model end to end.
  Filesystem and network sandboxes on the Lite substrate. Python SDK with
  one reference framework adapter. Capability manager, policy engine,
  hash-chained audit. Local secret vault. Exit criterion: a deliberately
  malicious reference agent provably cannot read secrets, reach the
  network, or escape its workdir, and every attempt is logged.
- **v0.5 — Tool and MCP.** MCP gateway as the adoption wedge. Tool sandbox
  with schema validation and output scanning. Initial provenance tagging.
  Single and role-based human approval. WASM plugin host. TypeScript SDK.
- **v1.0 — Production single-tenant.** Full provenance-aware access
  control. Browser and database sandboxes, memory compartments. OPA and
  Cedar policy adapters. gVisor backend. Token and money budgets.
  External audit anchoring and SIEM streaming. Control-plane API, CLI,
  and dashboard.
- **v2.0 — Multi-tenant and scale.** Cluster topology with ephemeral
  microVM scheduling. Firecracker and Kata backends. Strict multi-tenant
  isolation, high availability, sub-second revocation. Hardware
  attestation for the trusted computing base.
- **Enterprise — Assurance and compliance.** Compliance packs for SOC 2,
  ISO 27001, HIPAA, PCI-DSS, and GDPR. HSM and KMS integration, FIPS
  modules, customer-managed keys. Formal-methods work on the decision
  path and policy compiler. Air-gapped appliance distribution.

Detailed milestones, exit criteria, and open research items — notably for
provenance propagation fidelity — are tracked in the design document.

---

## FAQ

**Is this just Docker with a config file?**
No. Containers are one of several interchangeable isolation backends. The
product is the entity, capability, provenance, and policy model that sits
above them. A container provides a room; the Runtime decides what the agent
is allowed to do inside it, action by action.

**Do I have to change my framework to use it?**
No. Every framework ultimately calls a tool. The Runtime mediates the
tool-calling boundary, natively through MCP and through thin adapters for
custom protocols. Frameworks are protected without modifying their
internals.

**Does this replace SELinux, seccomp, or gVisor?**
No. It uses them. Those technologies are strong, static, kernel-enforced
protection. The Runtime adds a dynamic, intent-aware, provenance-aware
mediation layer above them, and relies on them as the non-bypassable
substrate beneath.

**Does provenance tracking catch every attack?**
No, and we will not claim it does. Provenance-Aware Access Control is a
conservative over-approximation: it will sometimes flag benign actions,
and it cannot guarantee coverage of every possible channel. It is
defense-in-depth, not a silver bullet. Its limits are documented in the
threat model.

**Can it run on a normal laptop?**
Yes. The default Lite tier uses Linux namespaces, seccomp, cgroups v2, and
eBPF, with overhead comparable to a container. Heavier tiers (gVisor,
microVM) are opt-in per risk. macOS and Windows are supported via a thin
VM and WSL2 respectively, with identical policy.

**Is the model itself trusted?**
No. The model is treated as semi-trusted; its outputs are untrusted
instructions. The Runtime constrains the *effects* of those instructions
regardless of which model produced them or how it was updated.

**What is the relationship to MCP?**
MCP (Model Context Protocol) is becoming the standard agent-to-tool
boundary. The Runtime functions as an MCP gateway and mediator, which is
the primary path to framework adoption without framework changes.

**When will there be code?**
After the RFC is reviewed and the open questions are resolved. The first
implementation target is v0.1 as described in the roadmap. This repository
intentionally contains design only until then.

---

## Vision

Autonomous agents are crossing from demos to production. The single
recurring blocker is the same in every organization: *how do we prove this
agent cannot do something catastrophic?*

There is no shared answer today. Every framework reinvents safety ad hoc,
every deployment re-derives the same controls, and no runtime treats the
agent as a first-class entity whose authority must be explicit, scoped,
provenance-aware, and fully audited.

AI Sandbox Runtime exists to be that shared answer: the security substrate
of the agentic era, owned by the community, transparent by construction,
and credible enough to sit between autonomous agents and production
systems.

The goal is simple to state and hard to build: **autonomy without
unchecked authority.**

---

## Contributing

This project is at the RFC stage. The most valuable contribution right now
is review of the design.

- Read the [design document](#rfc-and-design-references) and the threat
  model.
- Open issues for questions, disagreements, or gaps you find. Substantive
  critique of the security model is especially welcome.
- Suggest additional framework adapters, isolation backends, or policy
  use cases you would want supported.
- If you work on an AI framework, a container runtime, the Linux kernel, or
  security tooling, your perspective is directly relevant.

Once implementation begins, contribution will follow a standard open-source
process: a contributor guide, a code of conduct, signed commits, a security
disclosure policy, and clearly labeled entry-level issues. Design decisions
will continue to be recorded as Architecture Decision Records and discussed
in the open.

Security issues should never be filed as public issues; a responsible
disclosure channel will be published before the first release.

---

## License

AI Sandbox Runtime is licensed under **Apache License 2.0**.

The design and documentation are licensed under **Creative Commons
Attribution 4.0 (CC-BY-4.0)**.

A `LICENSE` file and any additional notices will accompany the first
release.

---

## RFC and Design References

The full architecture, threat model, security model, capability model,
policy engine, isolation strategy, provenance design, and roadmap are
specified in:

- `DESIGN.md` — AI Sandbox Runtime Design Document v1.0 (RFC)
- [`docs/RFC-002-architecture-v2.md`](docs/RFC-002-architecture-v2.md) —
  Architecture v2: observer/enforcement separation, isolation backend
  interface, provenance and policy standards, runtime API, SDK strategy,
  extensibility, and an updated threat model. Draft, open for comment.

The design document is the source of truth for this README. Where the two
disagree, the design document takes precedence. Both are open for comment.

---

*This project is design-only at present. There is no released software, no
published packages, and no stable API. Anything that looks like a command,
flag, or function name in this repository is illustrative, not
implementable.*
