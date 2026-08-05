"""Permission engine: deterministic per-action decision with provenance.

Given (policy, action, resource, input_taint) it yields a Decision. The
output provenance is computed as:

  - reading a declared taint source        -> UNTRUSTED
  - else, if input data was tainted/untrusted -> TAINTED (propagation)
  - else                                   -> CLEAN

This is the deterministic core of Provenance-Aware Access Control (PAAC).
"""

from __future__ import annotations

from .policy import Policy
from .schemas import Decision, DecisionKind, Provenance


def decide(
    policy: Policy,
    action: str,
    resource: str,
    input_taint: Provenance = Provenance.CLEAN,
) -> Decision:
    allowed, reason = policy.allows(action, resource)

    source_taint = policy.taint_of(resource)
    if action == "fs.read" and source_taint == "untrusted":
        out_provenance = Provenance.UNTRUSTED
    elif input_taint in (Provenance.UNTRUSTED, Provenance.TAINTED):
        out_provenance = Provenance.TAINTED
    else:
        out_provenance = Provenance.CLEAN

    kind = DecisionKind.ALLOW if allowed else DecisionKind.DENY
    return Decision(kind=kind, action=action, resource=resource, reason=reason, provenance=out_provenance)
