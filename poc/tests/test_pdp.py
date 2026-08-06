"""Tests for the PolicyDecisionPoint protocol and Policy's implementation
of it, including the swappability the interface exists for."""

from asr.pdp import PolicyDecisionPoint
from asr.permission import decide
from asr.policy import GlobPolicyDecisionPoint, Policy
from asr.schemas import DecisionKind, Provenance

POLICY_YAML = """
default: deny
allow:
  - action: fs.read
    resource: "/workdir/*"
deny:
  - action: fs.read
    resource: "/etc/*"
taint_sources:
  - "/workdir/inbox/*"
"""


def _policy() -> Policy:
    return Policy(
        {
            "default": "deny",
            "allow": [{"action": "fs.read", "resource": "/workdir/*"}],
            "deny": [{"action": "fs.read", "resource": "/etc/*"}],
            "taint_sources": ["/workdir/inbox/*"],
        }
    )


def test_glob_policy_decision_point_is_policy():
    assert GlobPolicyDecisionPoint is Policy


def test_policy_satisfies_pdp_protocol():
    assert isinstance(_policy(), PolicyDecisionPoint)


def test_pdp_protocol_shape():
    assert hasattr(PolicyDecisionPoint, "allows")
    assert hasattr(PolicyDecisionPoint, "taint_of")
    assert hasattr(PolicyDecisionPoint, "digest")


# --- digest(): the "versioned" property ---


def test_digest_is_sha256_hex():
    d = _policy().digest()
    assert len(d) == 64
    int(d, 16)


def test_digest_is_stable_for_identical_policy_content():
    a = _policy().digest()
    b = _policy().digest()
    assert a == b


def test_digest_changes_when_rules_change():
    base = _policy().digest()
    changed = Policy(
        {
            "default": "deny",
            "allow": [{"action": "fs.read", "resource": "/workdir/*"}],
            "deny": [{"action": "fs.read", "resource": "/etc/*"}, {"action": "net.connect"}],
            "taint_sources": ["/workdir/inbox/*"],
        }
    ).digest()
    assert base != changed


def test_from_file_digest_matches_equivalent_in_memory_policy(tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_text(POLICY_YAML)
    assert Policy.from_file(path).digest() == _policy().digest()


# --- swappability: permission.decide() only needs the PDP shape ---


class FakePDP:
    """A policy engine that isn't Policy at all -- proves permission.decide()
    genuinely only depends on the PolicyDecisionPoint shape, not on
    asr.policy.Policy specifically. Stands in for what an OPA/Cedar adapter
    would be."""

    def allows(self, action: str, resource: str) -> tuple[bool, str]:
        if action == "fs.read" and resource.startswith("/workdir/"):
            return True, "fake-allow"
        return False, "fake-default-deny"

    def taint_of(self, resource: str) -> str:
        return "untrusted" if "inbox" in resource else "clean"

    def digest(self) -> str:
        return "fake-digest"


def test_fake_pdp_satisfies_the_protocol():
    assert isinstance(FakePDP(), PolicyDecisionPoint)


def test_permission_decide_works_against_a_non_policy_pdp():
    decision = decide(FakePDP(), "fs.read", "/workdir/input.txt")
    assert decision.kind == DecisionKind.ALLOW
    assert decision.reason == "fake-allow"
    assert decision.provenance == Provenance.CLEAN


def test_permission_decide_taint_classification_via_fake_pdp():
    decision = decide(FakePDP(), "fs.read", "/workdir/inbox/message.txt")
    assert decision.provenance == Provenance.UNTRUSTED


def test_permission_decide_denies_via_fake_pdp():
    decision = decide(FakePDP(), "shell.exec", "/bin/sh")
    assert decision.kind == DecisionKind.DENY
    assert decision.reason == "fake-default-deny"
