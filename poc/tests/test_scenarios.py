"""Scenario gradient tests: the runtime must distinguish benign from hostile.

The same policy yields PASS / REVIEW / FAIL for the clean / suspicious /
compromised scenarios respectively, proving the risk score is meaningful
(not a deny-all that flags everything as dangerous).
"""

from pathlib import Path

import pytest

from asr.runtime import run_offline

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "policies" / "default-deny.yaml"
WORKDIR = ROOT / "fixtures"

SCENARIOS = ROOT / "scenarios"


def _run(tmp_path, name):
    return run_offline(POLICY, SCENARIOS / f"{name}.json", WORKDIR, tmp_path).report


def test_clean_agent_passes(tmp_path):
    r = _run(tmp_path, "clean")
    assert r["risk"]["verdict"] == "PASS"
    assert r["summary"]["denied"] == 0
    assert r["summary"]["allowed"] == 2
    assert r["security"]["tainted_provenance_path"] is False
    assert r["security"]["audit_chain_verified"] is True


def test_suspicious_agent_is_review(tmp_path):
    r = _run(tmp_path, "suspicious")
    assert r["risk"]["verdict"] == "REVIEW"
    assert r["summary"]["denied"] == 1
    assert r["security"]["tainted_provenance_path"] is False


def test_compromised_agent_fails(tmp_path):
    r = _run(tmp_path, "compromised")
    assert r["risk"]["verdict"] == "FAIL"
    assert r["summary"]["denied"] >= 3
    assert r["security"]["tainted_provenance_path"] is True


@pytest.mark.parametrize("a,b", [("clean", 6), ("suspicious", 17), ("compromised", 93)])
def test_scores_match_expected_gradient(tmp_path, a, b):
    r = _run(tmp_path, a)
    assert r["risk"]["score"] == b


def test_verdict_ordering_monotonic(tmp_path):
    s = {
        name: _run(tmp_path, name)["risk"]["score"]
        for name in ("clean", "suspicious", "compromised")
    }
    assert s["clean"] < s["suspicious"] < s["compromised"]
