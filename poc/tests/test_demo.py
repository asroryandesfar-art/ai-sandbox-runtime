"""Exercise the publication demo with the real offline mediator."""

import json

import yaml
from scripts import demo


def test_demo_reports_blocked_tools_taint_and_audit(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(demo, "OUT", tmp_path / "poc" / "reports" / "demo")

    assert demo.main() == 0

    output = capsys.readouterr().out
    assert "fs.read /workdir/inbox/message.txt [untrusted]" in output
    assert "fs.write /workdir/output.txt [tainted, derived_from=#3]" in output
    assert "BLOCKED net.connect" in output
    assert "BLOCKED shell.exec" in output

    audit = demo.OUT / "compromised" / "audit.jsonl"
    assert f"VERIFIED  {audit}" in output
    entries = [json.loads(line) for line in audit.read_text().splitlines()]
    assert len(entries) == 7
    assert entries[4]["record"]["derived_from"] == entries[3]["seq"]
    assert entries[5]["record"]["decision"] == "deny"
    assert entries[5]["prev_hash"] == entries[4]["hash"]


def test_demo_returns_failure_if_a_blocked_tool_is_allowed(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(demo, "OUT", tmp_path / "reports" / "demo")
    policy = yaml.safe_load(demo.POLICY.read_text())
    policy["deny"] = [rule for rule in policy["deny"] if rule["action"] != "net.connect"]
    policy["allow"].append({"action": "net.connect", "resource": "evil.example.com:443"})
    policy_path = tmp_path / "policy.yaml"
    policy_path.write_text(yaml.safe_dump(policy))
    monkeypatch.setattr(demo, "POLICY", policy_path)

    assert demo.main() == 1
    error = capsys.readouterr().err
    assert "Demo regression: compromised: tool decisions or provenance changed" in error
    assert "('net.connect', 'evil.example.com:443', 'allow'" in error
