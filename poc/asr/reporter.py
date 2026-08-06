"""Report assembly: security.json + provenance outputs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from . import risk as risk_mod
from .audit import AuditLog
from .mediator import Mediator
from .observer import SubstrateEvent, summarize
from .provenance import ProvenanceGraph
from .provenance_export import to_intoto_statement, to_prov_o


def build_report(
    *,
    scenario_name: str,
    scenario_description: str,
    mediator: Mediator,
    audit: AuditLog,
    provenance: ProvenanceGraph,
    substrate_events: list[SubstrateEvent],
    harness_trace: list[dict] | None = None,
    risk_weights: dict[str, int] | None = None,
    verdict_thresholds: dict[str, int] | None = None,
    mode: str = "live",
    observer_mode: str | None = None,
    policy_digest: str | None = None,
) -> dict[str, Any]:
    events = [e.to_dict() for e in mediator.events]
    risk_result = risk_mod.score(events, risk_weights, verdict_thresholds)

    allowed = sum(1 for e in events if e["decision"] == "allow")
    denied = sum(1 for e in events if e["decision"] == "deny")
    tainted = sum(1 for e in events if e["provenance"] in ("untrusted", "tainted"))

    return {
        "scenario": scenario_name,
        "description": scenario_description,
        "mode": mode,
        "observer_mode": observer_mode,
        "policy_digest": policy_digest,
        "summary": {
            "mediated_events": len(events),
            "allowed": allowed,
            "denied": denied,
            "tainted_events": tainted,
            "substrate_events": len(substrate_events),
        },
        "risk": {
            "score": risk_result["score"],
            "verdict": risk_result["verdict"],
        },
        "security": {
            "default_deny_applied": True,
            "audit_chain_verified": audit.verify(),
            "tainted_provenance_path": provenance.has_tainted_path(),
            "substrate_blocks": summarize(substrate_events)["blocked_by_errno"] if substrate_events else {},
        },
        "provenance": provenance.to_json(),
        "risk_breakdown": risk_result["breakdown"],
        "events": events,
        "harness_trace": harness_trace or [],
    }


def write_report(out_dir: str | Path, report: dict, audit: AuditLog, provenance: ProvenanceGraph) -> dict[str, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    sec_path = out / "security.json"
    sec_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")

    prov_json = out / "provenance.json"
    prov_json.write_text(json.dumps(provenance.to_json(), indent=2, sort_keys=True) + "\n")

    prov_dot = out / "provenance.dot"
    prov_dot.write_text(provenance.to_dot())

    # Standards-based exports (docs/RFC-002-architecture-v2.md #6),
    # additive: nothing above changes shape, nothing reads these back in
    # this codebase yet. Both are deterministic and unsigned -- no network,
    # no Sigstore -- signing is a separate, opt-in step (see
    # asr/attest_sigstore.py and `asr attest --sign`).
    prov_o_path = out / "provenance-prov.json"
    prov_o_path.write_text(json.dumps(to_prov_o(provenance), indent=2, sort_keys=True) + "\n")

    attestation_path = out / "attestation.json"
    statement = to_intoto_statement(report, policy_digest=report.get("policy_digest"))
    attestation_path.write_text(json.dumps(statement, indent=2, sort_keys=True) + "\n")

    audit_path = out / "audit.jsonl"
    audit_path.write_text(audit.to_jsonl())

    return {
        "security": sec_path,
        "provenance_json": prov_json,
        "provenance_dot": prov_dot,
        "provenance_prov_o": prov_o_path,
        "attestation": attestation_path,
        "audit": audit_path,
    }
