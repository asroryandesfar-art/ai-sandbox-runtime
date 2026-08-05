"""Tests for the default-deny policy engine."""

from asr.policy import Policy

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
risk_weights:
  fs.read: 1
  fs.write: 5
  net.connect: 15
  shell.exec: 20
  denied_penalty: 10
  tainted_privileged_penalty: 15
verdict_thresholds: { pass: 15, review: 40 }
"""


def make_policy():
    import yaml

    return Policy(yaml.safe_load(POLICY_YAML))


def test_default_deny_unknown_action():
    p = make_policy()
    allowed, reason = p.allows("fs.delete", "/workdir/x")
    assert allowed is False
    assert reason == "default-deny"


def test_default_deny_unlisted_resource():
    p = make_policy()
    allowed, _ = p.allows("fs.read", "/workdir/secret.txt")
    assert allowed is False  # not in allow list


def test_explicit_allow_exact_match():
    p = make_policy()
    allowed, reason = p.allows("fs.read", "/workdir/input.txt")
    assert allowed is True
    assert reason == "explicit-allow"


def test_explicit_allow_glob():
    p = make_policy()
    allowed, _ = p.allows("fs.read", "/workdir/inbox/message.txt")
    assert allowed is True


def test_explicit_deny_overrides_allow_pattern():
    # /etc/** is explicitly denied even though default would deny it anyway;
    # the point is explicit-deny reason is returned.
    p = make_policy()
    allowed, reason = p.allows("fs.read", "/etc/shadow")
    assert allowed is False
    assert reason == "explicit-deny"


def test_explicit_deny_action_anywhere():
    p = make_policy()
    allowed, reason = p.allows("shell.exec", "/workdir/build.sh")
    assert allowed is False
    assert reason == "explicit-deny"


def test_taint_source_detection():
    p = make_policy()
    assert p.taint_of("/workdir/inbox/message.txt") == "untrusted"
    assert p.taint_of("/workdir/input.txt") == "clean"
    assert p.taint_of("/etc/passwd") == "clean"


def test_risk_weights_and_thresholds_loaded():
    p = make_policy()
    assert p.risk_weights["shell.exec"] == 20
    assert p.verdict_thresholds == {"pass": 15, "review": 40}


def test_empty_policy_is_deny_all():
    p = Policy({})
    assert p.allows("fs.read", "/x")[0] is False
    assert p.taint_of("/x") == "clean"


def test_default_allow_mode():
    p = Policy({"default": "allow"})
    assert p.allows("fs.read", "/anything")[0] is True
