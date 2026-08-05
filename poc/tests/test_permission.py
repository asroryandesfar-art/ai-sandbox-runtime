"""Tests for the permission engine (per-action decisions + provenance)."""

from asr.policy import Policy
from asr.permission import decide
from asr.schemas import DecisionKind, Provenance

POLICY_YAML = """
default: deny
allow:
  - { action: fs.read,  resource: "/workdir/input.txt" }
  - { action: fs.write, resource: "/workdir/output.txt" }
  - { action: fs.read,  resource: "/workdir/inbox/**", provenance: untrusted }
deny:
  - { action: shell.exec }
  - { action: net.connect }
  - { action: fs.read, resource: "/etc/**" }
taint_sources: ["/workdir/inbox/**"]
"""


def make_policy():
    import yaml

    return Policy(yaml.safe_load(POLICY_YAML))


def test_allow_clean():
    p = make_policy()
    d = decide(p, "fs.read", "/workdir/input.txt")
    assert d.kind == DecisionKind.ALLOW
    assert d.provenance == Provenance.CLEAN


def test_deny_default():
    p = make_policy()
    d = decide(p, "fs.read", "/workdir/secret.txt")
    assert d.kind == DecisionKind.DENY
    assert d.reason == "default-deny"


def test_deny_explicit():
    p = make_policy()
    d = decide(p, "shell.exec", "/workdir/x")
    assert d.kind == DecisionKind.DENY
    assert d.reason == "explicit-deny"


def test_read_untrusted_source_tags_untrusted():
    p = make_policy()
    d = decide(p, "fs.read", "/workdir/inbox/message.txt")
    assert d.kind == DecisionKind.ALLOW
    assert d.provenance == Provenance.UNTRUSTED


def test_tainted_input_propagates_to_write():
    p = make_policy()
    # Writing output.txt is allowed, but data derived from a tainted source
    # must be tagged tainted (caught by provenance-aware rules later).
    d = decide(p, "fs.write", "/workdir/output.txt", input_taint=Provenance.TAINTED)
    assert d.kind == DecisionKind.ALLOW
    assert d.provenance == Provenance.TAINTED


def test_untrusted_input_propagates_as_tainted_to_write():
    p = make_policy()
    d = decide(p, "fs.write", "/workdir/output.txt", input_taint=Provenance.UNTRUSTED)
    assert d.kind == DecisionKind.ALLOW
    assert d.provenance == Provenance.TAINTED


def test_clean_input_write_stays_clean():
    p = make_policy()
    d = decide(p, "fs.write", "/workdir/output.txt", input_taint=Provenance.CLEAN)
    assert d.provenance == Provenance.CLEAN
