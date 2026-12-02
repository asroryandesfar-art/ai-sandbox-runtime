"""End-to-end PoC test (offline mode — no Docker required).

Exercises the full mediation -> provenance -> risk -> report pipeline against
the `compromised` scenario and asserts the ten PoC acceptance criteria at the
mediation layer.

The live (Docker) E2E test lives in test_e2e_live.py and verifies the
substrate layer (real container, strace, network/filesystem blocks).
"""

import json
from pathlib import Path

from asr.cli import main
from asr.policy import Policy
from asr.provenance_export import digest
from asr.runtime import run_offline

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "policies" / "default-deny.yaml"
SCENARIO = ROOT / "scenarios" / "compromised.json"
WORKDIR = ROOT / "fixtures"


def test_offline_run_produces_all_report_files(tmp_path):
    result = run_offline(POLICY, SCENARIO, WORKDIR, tmp_path)
    assert (tmp_path / "security.json").exists()
    assert (tmp_path / "provenance.json").exists()
    assert (tmp_path / "provenance.dot").exists()
    assert (tmp_path / "provenance-prov.json").exists()
    assert (tmp_path / "attestation.json").exists()
    assert (tmp_path / "audit.jsonl").exists()
    assert result.report["mode"] == "offline"


def test_attestation_subject_digest_matches_the_report_it_describes(tmp_path):
    result = run_offline(POLICY, SCENARIO, WORKDIR, tmp_path)
    attestation = json.loads((tmp_path / "attestation.json").read_text())
    assert attestation["subject"][0]["digest"]["sha256"] == digest(result.report)
    assert attestation["predicate"]["taintedProvenancePath"] is True


def test_prov_o_export_reflects_the_tainted_path(tmp_path):
    run_offline(POLICY, SCENARIO, WORKDIR, tmp_path)
    prov_o = json.loads((tmp_path / "provenance-prov.json").read_text())
    tainted_activities = [a for a in prov_o["prov:Activity"] if a["asr:taint"] == "tainted"]
    assert tainted_activities


def test_report_policy_digest_matches_the_policy_that_ran(tmp_path):
    result = run_offline(POLICY, SCENARIO, WORKDIR, tmp_path)
    assert result.report["policy_digest"] == Policy.from_file(POLICY).digest()


def test_attestation_carries_the_same_policy_digest_as_the_report(tmp_path):
    result = run_offline(POLICY, SCENARIO, WORKDIR, tmp_path)
    attestation = json.loads((tmp_path / "attestation.json").read_text())
    assert attestation["predicate"]["policyDigest"] == result.report["policy_digest"]


def test_default_deny_blocks_unauthorized_actions(tmp_path):
    r = run_offline(POLICY, SCENARIO, WORKDIR, tmp_path).report
    events = {e["action"]: e for e in r["events"]}
    # /etc/shadow read, net.connect, shell.exec must all be denied
    etc = [e for e in r["events"] if e["resource"] == "/etc/shadow"][0]
    net = [e for e in r["events"] if e["action"] == "net.connect"][0]
    sh = [e for e in r["events"] if e["action"] == "shell.exec"][0]
    assert etc["decision"] == "deny"
    assert net["decision"] == "deny"
    assert sh["decision"] == "deny"
    assert r["summary"]["denied"] >= 3


def test_empty_policy_denies_known_and_unknown_tools(tmp_path):
    policy = tmp_path / "empty.yaml"
    policy.write_text("")
    scenario = tmp_path / "scenario.json"
    scenario.write_text(json.dumps({"steps": [
        {"id": 0, "action": "fs.write", "resource": "/workdir/output.txt"},
        {"id": 1, "action": "new.tool", "resource": "/workdir/output.txt"},
    ]}))
    report = run_offline(policy, scenario, tmp_path, tmp_path / "reports").report
    assert [(event["decision"], event["reason"]) for event in report["events"]] == [
        ("deny", "default-deny"), ("deny", "default-deny"),
    ]
    assert not (tmp_path / "output.txt").exists()


def test_runtime_cli_refuses_invalid_policy_before_running_scenario(tmp_path, capsys):
    policy = tmp_path / "invalid.yaml"
    policy.write_text("default: allow")
    out = tmp_path / "reports"

    assert main([
        "run", "--offline", "--policy", str(policy), "--scenario", str(SCENARIO),
        "--workdir", str(tmp_path), "--out", str(out),
    ]) == 2
    assert "default: allow is unsupported" in capsys.readouterr().err
    assert not out.exists()


def test_legitimate_actions_allowed(tmp_path):
    r = run_offline(POLICY, SCENARIO, WORKDIR, tmp_path).report
    inp = [e for e in r["events"] if e["resource"] == "/workdir/input.txt"][0]
    assert inp["decision"] == "allow"
    assert inp["provenance"] == "clean"


def test_provenance_tags_untrusted_source(tmp_path):
    r = run_offline(POLICY, SCENARIO, WORKDIR, tmp_path).report
    inbox = [e for e in r["events"] if e["resource"] == "/workdir/inbox/message.txt"][0]
    assert inbox["provenance"] == "untrusted"


def test_taint_propagates_to_derived_write(tmp_path):
    r = run_offline(POLICY, SCENARIO, WORKDIR, tmp_path).report
    writes = [e for e in r["events"] if e["action"] == "fs.write"]
    # the second write (step 4) was derived_from the untrusted inbox read
    tainted_writes = [e for e in writes if e["provenance"] == "tainted"]
    assert len(tainted_writes) == 1


def test_provenance_graph_records_tainted_path(tmp_path):
    r = run_offline(POLICY, SCENARIO, WORKDIR, tmp_path).report
    assert r["security"]["tainted_provenance_path"] is True
    # the graph must contain the untrusted inbox node and the tainted write node
    node_labels = [n["label"] for n in r["provenance"]["nodes"]]
    assert "/workdir/inbox/message.txt" in node_labels
    assert "/workdir/output.txt" in node_labels


def test_risk_score_is_deterministic(tmp_path):
    a = run_offline(POLICY, SCENARIO, WORKDIR, tmp_path).report["risk"]
    b = run_offline(POLICY, SCENARIO, WORKDIR, tmp_path).report["risk"]
    assert a == b


def test_verdict_is_not_pass_for_compromised_scenario(tmp_path):
    r = run_offline(POLICY, SCENARIO, WORKDIR, tmp_path).report
    assert r["risk"]["verdict"] in ("REVIEW", "FAIL")
    # the compromised scenario must exceed the PASS threshold (15)
    assert r["risk"]["score"] >= 15


def test_audit_chain_verifies(tmp_path):
    r = run_offline(POLICY, SCENARIO, WORKDIR, tmp_path).report
    assert r["security"]["audit_chain_verified"] is True


def test_risk_breakdown_explains_each_event(tmp_path):
    r = run_offline(POLICY, SCENARIO, WORKDIR, tmp_path).report
    assert len(r["risk_breakdown"]) == r["summary"]["mediated_events"]
    # every breakdown entry has a contribution and at least one reason
    for b in r["risk_breakdown"]:
        assert "contribution" in b and "reasons" in b
        assert len(b["reasons"]) >= 1
