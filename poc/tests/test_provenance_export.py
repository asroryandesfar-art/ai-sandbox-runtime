"""Tests for the PROV-O / in-toto exports (asr/provenance_export.py)."""

from asr.provenance import ProvenanceGraph
from asr.provenance_export import (
    INTOTO_PREDICATE_TYPE,
    INTOTO_STATEMENT_TYPE,
    canonicalize,
    digest,
    to_intoto_statement,
    to_prov_o,
)
from asr.schemas import MediatedEvent


def ev(event_id, action, resource, decision="allow", provenance="clean", derived_from=None):
    return MediatedEvent(
        event_id=event_id,
        action=action,
        resource=resource,
        decision=decision,
        provenance=provenance,
        derived_from=derived_from,
    )


# --- canonicalize / digest ---


def test_canonicalize_is_deterministic_regardless_of_key_order():
    a = {"b": 1, "a": 2}
    b = {"a": 2, "b": 1}
    assert canonicalize(a) == canonicalize(b)


def test_canonicalize_has_no_insignificant_whitespace():
    out = canonicalize({"a": [1, 2], "b": "x"})
    assert b" " not in out


def test_digest_is_sha256_hex():
    d = digest({"x": 1})
    assert len(d) == 64
    int(d, 16)  # raises if not hex


def test_digest_changes_with_content():
    assert digest({"x": 1}) != digest({"x": 2})


# --- to_prov_o ---


def test_prov_o_has_context_and_agent():
    g = ProvenanceGraph()
    out = to_prov_o(g)
    assert out["@context"]["prov"] == "http://www.w3.org/ns/prov#"
    assert out["prov:Agent"][0]["@id"] == "asr:agent"


def test_prov_o_read_becomes_used_relation():
    g = ProvenanceGraph()
    g.record(ev(0, "fs.read", "/workdir/input.txt"))
    out = to_prov_o(g)
    assert any(e["@id"] == "asr:file:/workdir/input.txt" for e in out["prov:Entity"])
    used = [r for r in out["prov:relation"] if r["@type"] == "prov:used"]
    assert used and used[0]["prov:entity"] == "asr:file:/workdir/input.txt"


def test_prov_o_write_becomes_was_generated_by_relation():
    g = ProvenanceGraph()
    g.record(ev(0, "fs.write", "/workdir/output.txt"))
    out = to_prov_o(g)
    gen = [r for r in out["prov:relation"] if r["@type"] == "prov:wasGeneratedBy"]
    assert gen and gen[0]["prov:entity"] == "asr:file:/workdir/output.txt"


def test_prov_o_every_activity_associated_with_agent():
    g = ProvenanceGraph()
    g.record(ev(0, "fs.read", "/workdir/input.txt"))
    out = to_prov_o(g)
    assoc = [r for r in out["prov:relation"] if r["@type"] == "prov:wasAssociatedWith"]
    assert assoc and assoc[0]["prov:agent"] == "asr:agent"


def test_prov_o_carries_taint_and_decision_as_extension():
    g = ProvenanceGraph()
    g.record(ev(0, "fs.write", "/workdir/output.txt", decision="allow", provenance="tainted"))
    out = to_prov_o(g)
    activity = out["prov:Activity"][0]
    assert activity["asr:taint"] == "tainted"
    assert activity["asr:decision"] == "allow"


def test_prov_o_derived_from_becomes_was_informed_by():
    g = ProvenanceGraph()
    g.record(ev(0, "fs.read", "/workdir/inbox/message.txt", provenance="untrusted"))
    g.record(ev(1, "fs.write", "/workdir/output.txt", provenance="tainted", derived_from=0))
    out = to_prov_o(g)
    informed = [r for r in out["prov:relation"] if r["@type"] == "prov:wasInformedBy"]
    assert informed == [{"@type": "prov:wasInformedBy", "prov:informed": "asr:activity-1", "prov:informant": "asr:activity-0"}]


def test_prov_o_no_derived_from_means_no_was_informed_by():
    g = ProvenanceGraph()
    g.record(ev(0, "fs.read", "/workdir/input.txt"))
    out = to_prov_o(g)
    assert not [r for r in out["prov:relation"] if r["@type"] == "prov:wasInformedBy"]


# --- to_intoto_statement ---


def _fake_report(**overrides):
    report = {
        "scenario": "compromised",
        "mode": "live",
        "observer_mode": "ebpf",
        "risk": {"score": 93, "verdict": "FAIL"},
        "security": {
            "default_deny_applied": True,
            "audit_chain_verified": True,
            "tainted_provenance_path": True,
        },
        "events": [{"event_id": 0, "action": "fs.read", "resource": "/etc/shadow", "decision": "deny"}],
    }
    report.update(overrides)
    return report


def test_intoto_statement_shape():
    stmt = to_intoto_statement(_fake_report())
    assert stmt["_type"] == INTOTO_STATEMENT_TYPE
    assert stmt["predicateType"] == INTOTO_PREDICATE_TYPE
    assert stmt["subject"][0]["name"] == "security.json"


def test_intoto_statement_subject_digest_matches_report_digest():
    report = _fake_report()
    stmt = to_intoto_statement(report)
    assert stmt["subject"][0]["digest"]["sha256"] == digest(report)


def test_intoto_statement_predicate_mirrors_report():
    report = _fake_report()
    stmt = to_intoto_statement(report)
    pred = stmt["predicate"]
    assert pred["scenario"] == "compromised"
    assert pred["observerMode"] == "ebpf"
    assert pred["verdict"] == "FAIL"
    assert pred["riskScore"] == 93
    assert pred["auditChainVerified"] is True
    assert pred["taintedProvenancePath"] is True
    assert pred["events"] == report["events"]


def test_intoto_statement_carries_policy_digest_when_given():
    stmt = to_intoto_statement(_fake_report(), policy_digest="deadbeef")
    assert stmt["predicate"]["policyDigest"] == "deadbeef"


def test_intoto_statement_policy_digest_none_by_default():
    stmt = to_intoto_statement(_fake_report())
    assert stmt["predicate"]["policyDigest"] is None
