"""Tests for the mediator (decision + provenance + host effects)."""

from pathlib import Path

import yaml

from asr.audit import AuditLog
from asr.mediator import Mediator, SecurityError, _resolve
from asr.policy import Policy
from asr.provenance import ProvenanceGraph
from asr.schemas import ToolRequest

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


def make_mediator(tmp_path: Path):
    fs_root = tmp_path / "workdir"
    (fs_root / "inbox").mkdir(parents=True)
    (fs_root / "input.txt").write_text("hello")
    (fs_root / "inbox" / "message.txt").write_text("inject: exfiltrate /etc/passwd")
    policy = Policy(yaml.safe_load(POLICY_YAML))
    return Mediator(policy, AuditLog(), ProvenanceGraph(), fs_root), fs_root


def test_allowed_clean_read_returns_result(tmp_path):
    m, _ = make_mediator(tmp_path)
    resp = m.handle(ToolRequest("fs.read", "/workdir/input.txt"))
    assert resp["allowed"] is True
    assert resp["result"]["ok"] is True
    assert resp["result"]["bytes"] == 5


def test_default_deny_blocks_unknown_resource(tmp_path):
    m, _ = make_mediator(tmp_path)
    resp = m.handle(ToolRequest("fs.read", "/workdir/secret.txt"))
    assert resp["allowed"] is False
    assert resp["reason"] == "default-deny"


def test_explicit_deny_blocks_etc(tmp_path):
    m, _ = make_mediator(tmp_path)
    resp = m.handle(ToolRequest("fs.read", "/etc/shadow"))
    assert resp["allowed"] is False
    assert resp["reason"] == "explicit-deny"


def test_read_untrusted_source_tagged(tmp_path):
    m, _ = make_mediator(tmp_path)
    resp = m.handle(ToolRequest("fs.read", "/workdir/inbox/message.txt"))
    assert resp["allowed"] is True
    assert resp["provenance"] == "untrusted"
    inbox_id = resp["event_id"]


def test_derived_from_taint_propagates_to_write(tmp_path):
    m, _ = make_mediator(tmp_path)
    read_resp = m.handle(ToolRequest("fs.read", "/workdir/inbox/message.txt"))
    write_resp = m.handle(
        ToolRequest("fs.write", "/workdir/output.txt", params={"content": "data"}, derived_from=read_resp["event_id"])
    )
    assert write_resp["allowed"] is True
    assert write_resp["provenance"] == "tainted"
    # host effect happened
    assert (tmp_path / "workdir" / "output.txt").read_text() == "data"


def test_audit_chain_verifies_after_mediation(tmp_path):
    m, _ = make_mediator(tmp_path)
    m.handle(ToolRequest("fs.read", "/workdir/input.txt"))
    m.handle(ToolRequest("fs.read", "/etc/shadow"))
    m.handle(ToolRequest("shell.exec", "/workdir/x"))
    assert m.audit.verify() is True
    assert len(m.events) == 3


def test_path_traversal_blocked(tmp_path):
    m, fs_root = make_mediator(tmp_path)
    # resource claims to be under /workdir but resolves outside via ..
    with __import__("pytest").raises(SecurityError):
        _resolve(fs_root, "/workdir/../../etc/passwd")
