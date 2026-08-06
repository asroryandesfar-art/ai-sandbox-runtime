"""Standards-based exports of the provenance graph and a run's report.

docs/RFC-002-architecture-v2.md #6 identifies the gap in `provenance.py`:
the graph works, but it's a bespoke JSON/DOT format with no external
verifiability. "Auditable years later" needs a schema an auditor's own
tooling already understands, not a project-specific one. This module adds
that -- additively, with no change to `ProvenanceGraph`'s existing
`to_json()`/`to_dot()` output or `reporter.py`'s existing `security.json`
shape.

Two exports:

  - ``to_prov_o``: the graph re-expressed in W3C PROV-O vocabulary
    (Entity/Activity/Agent). Taint and decision have no PROV-O equivalent
    -- Provenance-Aware Access Control is this project's own contribution,
    not something the ontology anticipates -- so they're carried as an
    ``asr:`` extension, the same pattern any JSON-LD vocabulary layered on
    a base ontology uses.
  - ``to_intoto_statement``: an in-toto Statement (v1) attesting to one
    run's mediation decisions -- subject is the report's canonical digest,
    predicateType is project-specific (no existing standard predicate
    models "an AI sandbox runtime's per-action policy decisions"; SLSA's
    provenance predicate models build provenance, a different concept).
    Signing that statement is asr/attest_sigstore.py's job, deliberately
    kept separate and opt-in -- see that module's docstring for why.

Canonicalization (``canonicalize``/``digest``) is RFC 8785-compatible for
this project's data shapes specifically: str/int/bool/None/dict/list only,
no floats, so RFC 8785's ECMAScript number-formatting rules (the fiddly
part of the spec) never come into play. Sorted keys + no insignificant
whitespace + UTF-8 is sufficient here; this is not a general-purpose RFC
8785 implementation.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from .provenance import AGENT_NODE, ProvenanceGraph
from .schemas import Action

PROV_CONTEXT = {
    "prov": "http://www.w3.org/ns/prov#",
    "asr": "https://github.com/asroryandesfar-art/ai-sandbox-runtime/ns#",
}

INTOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
INTOTO_PREDICATE_TYPE = "https://github.com/asroryandesfar-art/ai-sandbox-runtime/attestation/policy-decision/v1"


def canonicalize(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def digest(obj: Any) -> str:
    return hashlib.sha256(canonicalize(obj)).hexdigest()


def to_prov_o(graph: ProvenanceGraph) -> dict:
    """PROV-O-vocabulary export of a ProvenanceGraph.

    Mapping (documented so the choices are auditable, not implicit):
      - fs.read:     entity(src) --prov:used-->            activity
      - fs.write:    entity(dst) --prov:wasGeneratedBy-->   activity
      - net.connect: entity(dst) --prov:wasGeneratedBy-->   activity
        (a connection attempt is modeled as "generating" contact with the
        endpoint entity, the same relation as a write, since both are the
        activity's outward effect on something external to the agent)
      - every activity --prov:wasAssociatedWith--> the agent
      - derived_from (set at mediation time when input taint was computed
        from a prior event) becomes prov:wasInformedBy between activities
    """
    entities = [
        {"@id": f"asr:{node['id']}", "@type": "prov:Entity", "prov:label": node["label"], "asr:nodeType": node["type"]}
        for node in graph.nodes.values()
        if node["id"] != AGENT_NODE
    ]

    activities: list[dict] = []
    relations: list[dict] = []
    for edge in graph.edges:
        activity_id = f"asr:activity-{edge['event_id']}"
        entity_node_id = edge["src"] if edge["action"] == Action.FS_READ.value else edge["dst"]

        activities.append(
            {
                "@id": activity_id,
                "@type": "prov:Activity",
                "asr:action": edge["action"],
                "asr:decision": edge["decision"],
                "asr:taint": edge["taint"],
            }
        )
        relations.append({"@type": "prov:wasAssociatedWith", "prov:activity": activity_id, "prov:agent": "asr:agent"})
        if edge["action"] == Action.FS_READ.value:
            relations.append({"@type": "prov:used", "prov:activity": activity_id, "prov:entity": f"asr:{entity_node_id}"})
        else:
            relations.append({"@type": "prov:wasGeneratedBy", "prov:entity": f"asr:{entity_node_id}", "prov:activity": activity_id})
        if edge.get("derived_from") is not None:
            relations.append(
                {
                    "@type": "prov:wasInformedBy",
                    "prov:informed": activity_id,
                    "prov:informant": f"asr:activity-{edge['derived_from']}",
                }
            )

    return {
        "@context": PROV_CONTEXT,
        "prov:Agent": [{"@id": "asr:agent", "@type": "prov:Agent", "prov:label": "agent"}],
        "prov:Entity": entities,
        "prov:Activity": activities,
        "prov:relation": relations,
    }


def to_intoto_statement(report: dict, *, policy_digest: str | None = None) -> dict:
    """Build an (unsigned) in-toto Statement attesting to one run's report.

    Subject digest is over the canonical JSON encoding of ``report`` (the
    same object graph reporter.py writes to security.json, just without
    the pretty-printing) -- reproducible by any verifier who parses
    security.json and re-canonicalizes it with this module's
    ``canonicalize``, rather than depending on exact file bytes.
    """
    risk = report.get("risk", {})
    security = report.get("security", {})
    return {
        "_type": INTOTO_STATEMENT_TYPE,
        "subject": [{"name": "security.json", "digest": {"sha256": digest(report)}}],
        "predicateType": INTOTO_PREDICATE_TYPE,
        "predicate": {
            "runtimeVersion": "ai-sandbox-runtime-poc/0.1",
            "scenario": report.get("scenario"),
            "mode": report.get("mode"),
            "observerMode": report.get("observer_mode"),
            "verdict": risk.get("verdict"),
            "riskScore": risk.get("score"),
            "policyDigest": policy_digest,
            "defaultDenyApplied": security.get("default_deny_applied"),
            "auditChainVerified": security.get("audit_chain_verified"),
            "taintedProvenancePath": security.get("tainted_provenance_path"),
            "events": report.get("events", []),
        },
    }
