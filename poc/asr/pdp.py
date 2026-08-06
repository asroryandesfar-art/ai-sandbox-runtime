"""PolicyDecisionPoint: the interface every policy engine implements.

docs/RFC-002-architecture-v2.md #7: the v1.0 roadmap already commits to
*both* OPA and Cedar adapters. Read literally that's two policy languages
with nothing to plug into -- each would get bolted onto permission.py
directly, and the next backend after that would be a third bespoke
integration. This is the shared contract that makes "adapter" literally
true.

Scoped to what permission.py's PAAC layer actually calls on a policy
engine today: is this (action, resource) allowed, and is this resource a
declared taint source. Taint *propagation* (input_taint -> output
Provenance, in permission.decide()) stays unconditional regardless of
which PDP is plugged in -- PAAC is this project's own contribution
layered on top of whatever engine answers the allow/deny question, not
something every engine has to reimplement. This mirrors how
asr/isolation.py's IsolationBackend was scoped to runtime.py's actual
calls rather than the Runtime API's illustrative (and not yet built)
SandboxSpec/SandboxHandle shape.

Non-negotiable properties for any PDP behind this interface (RFC-002 #7):

  - total: allows() always returns (bool, reason), never raises or
    returns "unknown" for an unmatched action/resource
  - default-deny: an engine that can't decide must refuse, not allow
  - side-effect-free: allows()/taint_of() are pure reads
  - versioned: digest() gives every implementation a way to identify
    exactly which policy version produced a decision; it flows into a
    run's attestation (provenance_export.to_intoto_statement's
    policyDigest via runtime.py), making a report traceable to the exact
    policy that produced it
  - signed: the policy itself as a provenance-tracked, Sigstore-attestable
    artifact -- not implemented yet; digest() is the prerequisite for it,
    signing is future work once asr/attest_sigstore.py extends past
    single-report attestations
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable


@runtime_checkable
class PolicyDecisionPoint(Protocol):
    """What permission.py needs from a policy engine."""

    def allows(self, action: str, resource: str) -> tuple[bool, str]:
        """Total, default-deny, side-effect-free: always returns
        (allowed, reason)."""
        ...

    def taint_of(self, resource: str) -> str:
        """"clean" or "untrusted" -- whether this resource is a declared
        taint source. Policy-authored classification, distinct from
        permission.py's taint *propagation*."""
        ...

    def digest(self) -> str:
        """Canonical digest identifying this exact policy version."""
        ...
