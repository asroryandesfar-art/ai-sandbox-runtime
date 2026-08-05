# RFC-002: Architecture v2 — Runtime Foundation

- **Status:** Draft
- **Relation to prior work:** Extends the design referenced from the README
  (`RFC and Design References`) and the as-built record in
  [`poc/docs/poc-design.md`](../poc/docs/poc-design.md). Does not supersede
  either; where this document and the PoC disagree on what exists today,
  the PoC is authoritative. Where this document and the README disagree on
  direction, this document should be treated as the more current source
  until merged back.
- **Reviewers:** open — this is a design document, not an implementation.

> Note on a pre-existing gap found during this review: the README's
> "RFC and Design References" section points at `DESIGN.md` as the v1
> source of truth. That file does not exist in the repository (`git log
> --all` shows no commit ever added it). This RFC does not attempt to
> reconstruct RFC v1; it treats the README itself — which is detailed
> enough to serve as v1 in practice — as the baseline it extends. Closing
> that link (either by writing `DESIGN.md` or by retargeting the README
> link at this file) is a separate, small task worth doing regardless of
> anything else here.

## 1. Motivation

The PoC (`v0.1.0-poc`) proved the mediation model end to end: default-deny
policy, hash-chained audit, taint-aware provenance, and a real (if
minimal) isolation substrate. It also proved something else, honestly
documented in its own limitations section: **every mechanism it uses today
is the one that does not scale to production** — `strace` as the observer,
Docker as the only substrate, a single hand-rolled policy format, no
backend abstraction, no formal SDK contract.

That is not a criticism of the PoC; a PoC that used production-grade
mechanisms would not have shipped in the PoC's timeframe. It is the reason
this RFC exists. The question this document answers is not "what feature
should we add next" — it is **"which of today's PoC mechanisms are load
bearing for years, and which are scaffolding that must be replaced before
anything is built on top of them."**

The core architectural finding: **v0 does not yet separate *observation*
from *enforcement*, or *intent* from *mechanism*.** `strace` conflates
watching with policing. `Sandbox` in `asr/sandbox.py` is Docker-shaped, not
backend-shaped. Fixing this separation is the prerequisite for every
downstream decision in this document (isolation backend, policy adapters,
provenance standard, SDKs). It is why §16 puts it first, ahead of anything
that looks like a feature.

## 2. Non-Goals

- Not an orchestrator, not a Kubernetes replacement, not an agent
  framework. The Runtime mediates; it does not schedule fleets or run
  agent loops.
- Not a rewrite. Every recommendation below is additive to the existing
  `poc/asr/*` module boundaries (`policy.py`, `permission.py`,
  `mediator.py`, `provenance.py`, `audit.py`, `risk.py`, `observer.py`,
  `sandbox.py`) — they become implementations of new interfaces, not
  replacements.
- Not a feature race against LangGraph/CrewAI/MCP tooling. Nothing here is
  justified by "competitors have it." Everything here is justified by a
  named bottleneck.
- Not a mandate to rewrite the runtime core in a different language. The
  PoC is Python; §10 explicitly keeps it Python through v1.0 and only
  raises a language question as an *open question* for the v2.0
  multi-tenant era, not a v2 decision.

## 3. Bottleneck Summary

| # | Bottleneck in v0/PoC | Where it lives | Why it matters long-term |
|---|---|---|---|
| 1 | Observer and enforcer are the same mechanism (`strace`) | `asr/observer.py`, `asr/sandbox.py` seccomp denylist | Observation tooling (ptrace) cannot be the enforcement boundary; conflating them caps both accuracy and safety |
| 2 | No isolation backend abstraction | `asr/sandbox.py` is Docker-shaped | Every future substrate (gVisor, microVM) becomes a rewrite instead of a plug-in |
| 3 | Provenance is a bespoke JSON/DOT graph | `asr/provenance.py` | Not independently verifiable years later; no standard a third-party auditor can point tooling at |
| 4 | Policy is a hand-rolled glob matcher | `asr/policy.py` | Cannot be statically analyzed, diffed for permissiveness, or formally verified; roadmap already commits to OPA *and* Cedar, which today have no common interface to plug into |
| 5 | No stable wire contract | `asr/runtime.py`, `asr/cli.py` call functions directly | SDKs (Python now, TS at v0.5) have nothing durable to bind to; every internal refactor is a breaking change |
| 6 | No plugin/extension boundary | n/a (doesn't exist yet) | v0.5 roadmap commits to a WASM plugin host with nothing specified about its capability model |

Everything in §5–§11 is one of these six bottlenecks made concrete.

## 4. Observer Layer

**Finding: `strace` is correctly used in the PoC and correctly out of place
in production.** It is `ptrace`-based: two context switches per syscall,
100–1000× overhead under I/O-heavy load, and — this is the disqualifying
property, not the overhead — **it is an observation tool, not a security
boundary.** A traced process can detect tracing and a `ptrace`-based
inspection is subject to TOCTOU on argument buffers. `poc-design.md`
already says this ("production would use eBPF/LSM so ptrace ... "). This
RFC specifies the replacement concretely rather than leaving it as a
footnote.

| Mechanism | Role | When it applies here | Trade-off |
|---|---|---|---|
| `strace`/`ptrace` | Observe only | Kept as a **dev/demo mode** (`--offline` style), never on the enforcement path | Prohibitive overhead at scale; observable and evadable by the tracee; cannot be the reference monitor |
| **eBPF** (tracepoint/kprobe + ring buffer) | Observe (production) | Replaces `asr/observer.py`'s parser as the default in live mode | Low overhead, in-kernel aggregation, hard to evade from userspace. Requires a modern kernel; needs a graceful floor for older ones |
| **seccomp-bpf** | Enforce, layer 0 | Already present as a denylist in `sandbox.py`; graduate to an allowlist | Cheap, in-kernel, no privilege required at run time. Cannot safely deref pointers — argument inspection is shallow |
| **seccomp-notify** (`SECCOMP_RET_USER_NOTIF`) | Enforce, deep argument inspection | Only when a decision needs to read syscall argument *content* (e.g., which path, which host) rather than which syscall | Adds per-call latency; must fetch tracee memory correctly or it re-introduces the TOCTOU it's meant to fix |
| **Landlock** | Enforce, unprivileged FS/net | Best fit for the `Lite` isolation tier described in the README (namespaces + seccomp + cgroups + eBPF) | No root required — this is the thing that lets a contributor run the Runtime on a laptop with no admin rights. Scope is still narrow (FS + TCP; no IPC-level policy) |
| AppArmor / SELinux | MAC, host-level | Optional, packaged as *distribution profiles*, never part of the core policy path | Real value for operators who already run a hardened distro; near-zero value as a portable default because coverage and syntax vary by distro |

**Decision:** `asr/observer.py` becomes an interface with two
implementations — `StraceObserver` (kept, dev-only) and `EBPFObserver`
(new, default in live mode). Enforcement moves off `strace`'s seccomp
denylist onto an explicit default-deny **allowlist**, with Landlock added
alongside seccomp for the unprivileged case. This is a v0.1-scope change:
it is the direct fix for bottleneck #1 and has no dependency on anything
else in this document.

## 5. Isolation Substrate

The README's isolation diagram already names the right tiers — `Lite`
(namespaces + seccomp + cgroups v2 + eBPF), `Strong` (gVisor), `Max`
(Firecracker/Kata), `Sandbox` (WASM, for plugins, see §11). This RFC does
not change those tier names. What it adds is the missing piece: **there is
currently no interface those tiers implement.** `asr/sandbox.py` today
*is* the Docker implementation — `SandboxConfig`, `build_image`, `Sandbox`
are Docker-shaped, not tier-shaped.

```python
# Illustrative shape, not final API.
class IsolationBackend(Protocol):
    def create(self, spec: SandboxSpec) -> SandboxHandle: ...
    def start(self, handle: SandboxHandle) -> None: ...
    def exec(self, handle: SandboxHandle, action: Action) -> Effect: ...
    def observe(self, handle: SandboxHandle) -> Iterator[Event]: ...
    def destroy(self, handle: SandboxHandle) -> None: ...
```

`DockerBackend` (today's `sandbox.py`, renamed/wrapped, not rewritten)
becomes the first implementation of `IsolationBackend` for the `Lite` tier
transition period; `GVisorBackend` (`Strong`) and `MicroVMBackend`
(`Max`, Firecracker first, Kata-style device model as an alternative) are
added behind the same interface later, per the existing roadmap ordering
(gVisor at v1.0, Firecracker/Kata at v2.0). Nothing about this requires
Docker to be a trust boundary — it stays what the README already says it
is: one interchangeable packaging/isolation backend among several,
selected per risk tier.

**AI-specific consideration the panel flags explicitly:** GPU access is
the swing factor between `Strong` and `Max` for inference/training
workloads. gVisor has `nvproxy`; microVMs need VFIO passthrough, which is
heavier to operate correctly (device model, driver version pinning,
memory-scrub-on-release for a *shared* GPU across tenants). This is a
real, not cosmetic, distinction and should be an explicit exit criterion
on the `Strong`/`Max` backend work, not discovered late.

**Decision:** define `IsolationBackend` now (v0.1, alongside the observer
split); implement only `DockerBackend` against it initially. This costs
one abstraction layer and unblocks every later backend without a rewrite.

## 6. Provenance Engine

`asr/provenance.py`'s taint-tagged graph is the project's signature
contribution (PAAC) and it works today. The gap is not the model — it's
that the artifact is a **bespoke JSON/DOT graph with no external
verifiability.** "Auditable years later" cannot rest on a project-specific
format; it has to rest on something an auditor's own tooling already
understands.

| Need | Adopt | Why not build bespoke |
|---|---|---|
| Lineage model (entity/activity/agent) | **W3C PROV-O** vocabulary as the schema PAAC's graph is expressed in | Reinventing lineage semantics is exactly the kind of complexity this review is supposed to prevent |
| Attestation of what ran / what was allowed | **in-toto** attestations, **SLSA** provenance predicate | Both already assume "runtime made a policy decision" as an attested fact — a natural fit for PAAC's allow/deny/escalate |
| Tamper-evidence | Keep `asr/audit.py`'s hash-chained log; treat it as a Merkle-style append log | This is already correct in the PoC — don't replace it, just don't let it stay the *only* mechanism (see next row) |
| Non-repudiation / external anchoring | **Sigstore** (cosign/Fulcio/Rekor, keyless) for signing + a public transparency log | v1.0 roadmap already lists "external audit anchoring" with no mechanism named — this is that mechanism |
| Reproducible hashing | Canonical JSON (RFC 8785) before hashing | Without canonicalization, semantically identical records hash differently and the chain becomes fragile to serializer changes |

**AI-specific note:** unlike a syscall trace, an agent's actions are not
reproducible from inputs alone. The provenance record must capture *why* a
decision was made — model/prompt hash, which policy rule fired, PAAC's
taint classification at decision time — not just *what* happened. This is
already partially true in `mediator.py`'s decision recording; it should be
made an explicit, versioned field in the provenance schema rather than an
implicit side effect of how the mediator happens to log.

**Decision:** no schema rewrite at v0.1. Add PROV-O-compatible field names
and a Sigstore-signed export path as additive fields on the existing
graph, so nothing already relying on `provenance.json`/`.dot` breaks.

## 7. Policy Engine

The v1.0 roadmap already commits to **both** OPA and Cedar adapters. Read
literally, that is two policy languages with no shared contract to plug
into — each would end up bolted directly onto `mediator.py`, and the next
policy backend after that would be a third bespoke integration.

**Decision: introduce a Policy Decision Point (PDP) interface now; OPA and
Cedar become interchangeable implementations of it, not two special
cases.**

```python
class PolicyDecisionPoint(Protocol):
    def decide(self, request: ActionRequest) -> Decision:  # allow/deny/modify/escalate
        ...
```

`asr/policy.py`'s current glob matcher becomes the first (and default,
zero-dependency) PDP implementation — kept, not discarded, since it is
what makes `make demo` require no external services today. OPA/Rego and
Cedar are added as opt-in PDPs behind the same interface at v1.0, exactly
where the roadmap already places them.

| | OPA/Rego | Cedar | Bespoke DSL (rejected) |
|---|---|---|---|
| Ecosystem | Large, CNCF, mature tooling (`opa eval`, bundles, coverage) | Smaller, newer, AWS-backed | None — you build all tooling yourself |
| Formal analysis | Analyzable, not formally verified | Designed for it — Lean-backed semantics, "is policy A more permissive than B" is a native query | Only as good as the prover you build, which is a multi-year investment on its own |
| Fit with this project | Strong adoption/momentum argument | Rust-native, strongest fit if formal verification of the decision path becomes a real deliverable (§14 threat model calls this out as residual risk) | Rejected: undecidable risk (DSLs creep toward Turing-completeness) and zero ecosystem leverage |

Non-negotiable properties for *any* PDP behind the interface, independent
of which one is chosen: **total** (always returns a decision, never
"unknown"), **default-deny**, **side-effect-free**, **versioned**, and
**signed** (the policy itself becomes a provenance-tracked artifact, per
§6).

## 8. Runtime API

Today, `asr/runtime.py` and `asr/cli.py` call the mediator's Python
functions directly — there is no wire boundary at all. That's correct for
a single-process PoC and becomes the blocker the moment there's a second
language SDK (TypeScript, per the v0.5 roadmap) or a control-plane API
(per v1.0).

**Decision: define one stable, declarative contract — a `SandboxSpec` —
and put it behind gRPC/protobuf**, for three concrete reasons: it's
netral-language (unblocks §10 without four bespoke bindings), it
streams naturally (events/telemetry don't fit request/response well), and
schema evolution via field numbers is exactly the SemVer story a `v1`
surface needs. This mirrors the pattern that already worked for OCI +
CRI in the container ecosystem: a small stable spec, swappable backend
underneath.

```
SandboxSpec        # intent, not mechanism — never exposes "seccomp profile" or "cgroup path"
  resources: {cpu, mem, gpu}
  mounts:    [{path, read_only}]
  network:   {egress_allowlist}
  isolation: {tier: lite | strong | max}
  policy_ref: <hash of a signed policy bundle>

Lifecycle:  create · start · exec · wait · kill · destroy
Streams:    events (mediator decisions) + telemetry (observer output, OTel-shaped)
```

The API expresses *intent* (what the agent needs); the `IsolationBackend`
(§5) and PDP (§7) translate intent into seccomp/Landlock/gVisor/microVM
mechanics. This is what makes backends swappable without touching
application code — the explicit goal stated in the brief for this
review.

**Scope discipline:** this is a v0.5–v1.0 item (control-plane API is
already v1.0 roadmap), not a v0.1 item. Building it before the observer
split (§4) and backend interface (§5) exist would mean designing a
contract for mechanisms that don't have stable shapes yet.

## 9. SDK Strategy

The roadmap already sequences this correctly — Python at v0.1, TypeScript
at v0.5 — and this RFC does not change that sequencing. What it adds is
the *shape*: once §8's gRPC contract exists, every SDK is a thin generated
client plus an idiomatic wrapper, not an independent reimplementation of
the mediator's logic. A conformance test suite (already implied by
"identical policy" in the README's FAQ) runs against every SDK to keep
Python and TypeScript behaviorally identical.

**Explicitly deferred, not decided:** whether the core daemon itself is
ever rewritten out of Python (e.g., into Rust, for the memory-safety and
embeddability argument that would matter most once Go/Rust/Rust SDKs are
also wanted). That question is real but has no urgency before the v2.0
multi-tenant/scale era, and deciding it now would be exactly the kind of
premature complexity this review is supposed to catch. It's tracked as an
open question in §17, not a decision here.

## 10. Extensibility (Plugins)

The v0.5 roadmap commits to a WASM plugin host with no capability model
specified yet. The panel's concern, stated plainly: **a plugin system for
a security runtime is itself new attack surface**, so the rule has to be
absolute — plugins never run inside the trusted computing base and never
inherit the sandboxed agent's privileges.

**Decision:** two tiers, not one.

| Tier | Substrate | Used for | Control |
|---|---|---|---|
| Untrusted extension | WASM (Wasmtime), matches the README's existing `Sandbox` isolation tier | Policy hooks, telemetry enrichment, provenance transforms | Capabilities declared and enforced by the host; deterministic; fail-closed |
| Trusted backend driver | Out-of-process, reviewed, signed | `IsolationBackend` implementations themselves (§5) | Signed (Sigstore, §6), pinned by hash, covered by the conformance suite |

**Fail-closed is the one rule that cannot be relaxed:** a plugin that
crashes, times out, or exceeds its declared capabilities results in
`deny`, never in falling through to allow. This is a direct extension of
the "we fail closed" principle already stated in the README's Security
Philosophy section — applied specifically to the new surface a plugin
host introduces.

## 11. Threat Model Delta

The README's Security Philosophy section already states the honest
baseline (Qubes-style: state limits openly, no perfect-security claims).
This section adds what changes given §4–§10, rather than restating the
whole model.

| New/changed surface | Threat | Mitigation |
|---|---|---|
| eBPF observer (§4) | Kernel version fragmentation; a BPF program itself becoming a bug surface | CO-RE/BTF for portability; verifier-checked programs; graceful degrade to `strace` on unsupported kernels (dev/demo path only, never silently promoted to "production mode") |
| Backend interface (§5) | A backend implementation lies about isolation guarantees it provides | Conformance test suite (§9/§10) asserts observable isolation properties per backend, not just API shape compliance |
| GPU passthrough (§5) | Cross-tenant residue in shared GPU memory | Explicit scrub-on-release requirement before any multi-tenant GPU backend ships (v2.0 scope) — named here so it isn't discovered late |
| PDP plugin surface (§7) | A malicious or buggy Rego/Cedar policy bundle | Policies are signed provenance artifacts (§6); PDP is required to be total and default-deny regardless of which language authored it |
| gRPC control plane (§8) | New network-facing attack surface once a control plane exists | Control plane is out of TCB scope for v0.1/v0.5; when it ships (v1.0) it inherits the capability-token model already specified in the README, not a new auth scheme |
| WASM plugin host (§10) | Plugin escapes its capability sandbox | Wasmtime's capability-scoped model + fail-closed (§10); plugins never hold agent capabilities directly |
| Non-deterministic agent behavior (AI-specific, unchanged from v0 but worth restating) | Prompt injection causing an action that's technically capability-valid | Unchanged: PAAC (§6) is the backstop — this RFC doesn't touch that model, only how it's exported/anchored |

**Residual risk, stated plainly (unchanged in kind, more precise in
detail):** shared-kernel escape until `Strong`/`Max` tiers exist; hardware
side-channels (Spectre-class) regardless of tier; GPU isolation maturity
lagging CPU isolation maturity; 0-days in gVisor's Sentry or any VMM used.
None of this RFC's recommendations claim to close these — they're named so
they stay visible, per the project's own "no hidden access" principle
applied to its own limitations.

## 12. Decision Matrix

| Area | v2 decision | Status relative to existing roadmap |
|---|---|---|
| Observer | eBPF default in live mode; `strace` demoted to dev-only | New — closes a gap the PoC already flagged but didn't schedule |
| Enforcement floor | seccomp allowlist + Landlock | New — upgrades the PoC's seccomp *denylist* |
| Isolation backends | `IsolationBackend` interface now; `Lite`/`Strong`/`Max` tiers unchanged | Matches existing README diagram; adds the missing interface |
| Provenance | PROV-O/in-toto/SLSA fields + Sigstore export, additive to current graph | New mechanism for an already-roadmapped goal ("external audit anchoring") |
| Policy | PDP interface; glob matcher (default), OPA, Cedar as interchangeable implementations | Matches existing roadmap ("OPA and Cedar adapters"); adds the interface that makes "adapters" literally true |
| Runtime API | gRPC + `SandboxSpec`, intent-based | New — fills an unspecified gap ahead of v1.0's "control-plane API" |
| SDK | Thin generated clients + conformance suite; core stays Python through v1.0 | Matches existing Python→TS sequencing; explicitly defers the language-of-core question |
| Extensibility | WASM (untrusted) vs. signed driver (trusted), fail-closed | Matches existing v0.5 "WASM plugin host" line; adds the capability model it lacked |

## 13. Risk Analysis

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Observer/enforcement split (§4) delayed past v0.1 | Medium | High — every subsequent backend inherits the strace-as-enforcer flaw | Sequence it first (§14); it has no dependency on anything else |
| `IsolationBackend` interface designed too early, wrong shape guessed | Low-Medium | Medium — one refactor, not a rewrite, since only `DockerBackend` exists to migrate | Keep the interface minimal (create/start/exec/observe/destroy); resist adding backend-specific fields until a second backend exists to generalize from |
| PDP interface adds overhead before OPA/Cedar are actually integrated | Low | Low | Default implementation is still today's zero-dependency glob matcher; the interface costs one indirection, not a new dependency |
| Provenance schema changes break existing `provenance.json`/`.dot` consumers | Low | Medium | Additive fields only (§6); no field removal or renaming at v2 |
| gRPC/API work started before backend interface stabilizes | Medium | High — API would leak mechanism details that later change | Explicit sequencing gate in §14: API work does not start before §4+§5 ship |
| Scope creep: Rust core rewrite pulled in "for the SDK story" | Medium | High — directly violates the review's own instruction against unnecessary complexity | Explicitly deferred to an open question (§17), not a v2 decision |

## 14. Priority / Sequencing

Ordered by dependency, not by importance — everything here is a
prerequisite for something later, which is the point:

1. **Observer split + enforcement upgrade (§4).** No dependencies. Fixes
   the bottleneck that would otherwise be inherited by every later
   backend.
2. **`IsolationBackend` interface, `DockerBackend` as sole implementation
   (§5).** Depends on nothing; unblocks `Strong`/`Max` backends without a
   rewrite when the roadmap reaches them.
3. **Provenance standard fields + Sigstore export (§6).** Independent of
   1–2; can proceed in parallel.
4. **PDP interface, glob matcher as default implementation (§7).**
   Independent of 1–2; can proceed in parallel. OPA/Cedar adapters
   themselves stay at v1.0 as already roadmapped — only the interface
   moves earlier.
5. **gRPC `SandboxSpec` contract (§8).** Depends on 1 and 2 having stable
   shapes — do not start before the observer and backend interfaces
   exist, or the contract will encode mechanisms that are still moving.
6. **SDK generation off the contract (§9).** Depends on 5.
7. **WASM plugin host (§10).** Depends on 4 (policy hooks are a plugin
   use case) and benefits from 5 existing, but is not blocked by it.

Items 1–4 are v0.1-scope refinements to work already in flight. Items 5–7
land where the existing roadmap already places them (v0.5–v1.0) — this
RFC does not pull them earlier.

## 15. Roadmap — Refinement, Not Replacement

The existing README roadmap (v0.1 Trusted Boundary → v0.5 Tool and MCP →
v1.0 Production single-tenant → v2.0 Multi-tenant → Enterprise) is sound
and this RFC does not introduce a competing version scheme. It adds
concrete exit criteria to milestones that were previously stated as
feature bullets:

- **v0.1 Trusted Boundary** — add: observer/enforcement split lands
  (§4/§14 item 1); `IsolationBackend` interface exists even though
  `DockerBackend` is still the only implementation (§14 item 2).
- **v0.5 Tool and MCP** — add: WASM plugin host ships with the two-tier
  capability model from §10, not an undifferentiated "run WASM" host.
- **v1.0 Production single-tenant** — add: OPA and Cedar are literally
  interchangeable PDP implementations (§7), verifiable by swapping one
  for the other in a test without touching `mediator.py`; gRPC
  `SandboxSpec` (§8) is the only path the control-plane API, CLI, and
  dashboard use — none of them call into the mediator directly.
- **v2.0 Multi-tenant and scale** — add: GPU memory scrub-on-release is a
  named exit criterion for any multi-tenant GPU-passthrough backend
  (§11), not an implicit assumption.
- **Enterprise** — unchanged; this RFC doesn't have new input here.

## 16. Open Questions

1. Does `IsolationBackend`'s minimal shape (create/start/exec/observe/
   destroy) survive contact with a second real backend (gVisor), or does
   gVisor's `nvproxy` GPU path force a field the interface didn't
   anticipate?
2. Cedar's formal-verification story is real for isolated policy
   analysis — is it strong enough to reason about the *combination* of
   PDP decision + mediator enforcement + backend isolation as one
   property, or does that require separate, non-Cedar tooling regardless
   of which PDP is chosen?
3. seccomp-notify vs. BPF-LSM for deep argument inspection at scale —
   which one actually wins on latency and TOCTOU-safety once measured,
   not just on paper?
4. What is the minimum kernel/feature floor (BTF/CO-RE availability,
   Landlock network support landed in 6.7) the project is willing to
   require, versus degrading gracefully — and what does "degrade
   gracefully" mean for a security runtime specifically, where the
   degraded mode must not silently look like the strong mode?
5. Is a Rust (or other memory-safe systems language) core daemon ever
   justified, and if so at what trigger — SDK count, latency requirement,
   or multi-tenant isolation needs at v2.0? (Deliberately unanswered here
   per §9/§13 — flagged, not decided.)
6. How much of PROV-O/in-toto/SLSA should be adopted verbatim versus
   treated as a vocabulary to borrow field names from, given the existing
   hash-chained `audit.py` log already satisfies tamper-evidence on its
   own?
7. What WASM capability surface is expressive enough for real policy
   hooks and telemetry transforms without becoming wide enough to defeat
   the fail-closed guarantee in §10?

## 17. Alternatives Considered

- **Bespoke policy DSL instead of OPA/Cedar adapters behind a PDP
  interface.** Rejected: the roadmap already commits to two languages: a
  third, bespoke one adds ecosystem cost with no offsetting benefit, and
  risks creeping toward an undecidable language as requirements grow.
- **REST/JSON instead of gRPC for the Runtime API.** Rejected: streaming
  events/telemetry is a first-class need (mediator decisions, observer
  output), and schema evolution via protobuf field numbers is a better
  fit for a `v1` surface meant to stay stable for years than ad hoc JSON
  versioning.
- **Rewriting `asr/sandbox.py` directly for gVisor/microVM support
  instead of introducing `IsolationBackend`.** Rejected: this is the same
  mistake the PoC already made once with Docker — it would just move the
  coupling from "Docker-shaped" to "Docker-and-gVisor-shaped," still not
  generalized for the third backend.
- **Keeping `strace` as the long-term observer with heavier
  optimization.** Rejected: the disqualifying property isn't overhead,
  it's that a `ptrace`-based tool cannot serve as an enforcement boundary
  regardless of how fast it's made.

## 18. Compatibility

Everything in §4–§10 is additive to the current PoC module boundaries.
No existing file (`policy.py`, `permission.py`, `mediator.py`,
`provenance.py`, `audit.py`, `risk.py`, `observer.py`, `sandbox.py`)
needs to be deleted or rewritten from scratch; each becomes the first
implementation behind a new interface. The `--offline` demo path and the
71 unit + 8 integration tests documented in the CHANGELOG are expected to
keep passing unmodified through the observer split and backend interface
work (items 1–2 in §14) — if they don't, that's a signal the interface
was drawn in the wrong place, not that the tests need updating.
