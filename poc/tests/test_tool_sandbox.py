"""Unit tests for asr/tool_sandbox.py's check() -- pure, no MCP/Mediator
involved. See docs/superpowers/specs/2026-08-06-tool-sandbox-design.md."""

import pytest

from asr.tool_sandbox import check, requires_escalation

# --- fs.read / fs.write: resource shape is the mediator/policy's job ---


def test_fs_read_any_resource_passes_check_resource_is_policys_job():
    # tool_sandbox no longer gates fs.read/fs.write on resource shape --
    # out-of-/workdir paths (e.g. /etc/shadow) are the mediator/policy's
    # job (they reach a clean explicit-deny). check() only concerns itself
    # with content size and secrets for writes; a read always passes here.
    assert check("fs.read", "/workdir/input.txt", {}) == (True, "")
    assert check("fs.read", "/etc/shadow", {}) == (True, "")


# --- fs.write: content size limit ---


def test_fs_write_content_within_limit_is_ok():
    ok, _reason = check("fs.write", "/workdir/out.txt", {"content": "hello"})
    assert ok is True


def test_fs_write_content_too_large_is_rejected():
    big = "x" * 2_000_000
    ok, reason = check("fs.write", "/workdir/out.txt", {"content": big})
    assert ok is False
    assert reason == "content-too-large: 2000000 bytes > 1000000 limit"


def test_fs_write_content_at_exact_limit_is_ok():
    exact = "x" * 1_000_000
    ok, _reason = check("fs.write", "/workdir/out.txt", {"content": exact})
    assert ok is True


def test_fs_write_content_one_byte_over_limit_is_rejected():
    over = "x" * 1_000_001
    ok, _reason = check("fs.write", "/workdir/out.txt", {"content": over})
    assert ok is False


# --- fs.write: secret-pattern content scanning ---


def test_fs_write_aws_access_key_is_rejected():
    ok, reason = check("fs.write", "/workdir/out.txt", {"content": "key=AKIAABCDEFGHIJKLMNOP"})
    assert ok is False
    assert reason == "content-scan: possible secret (aws-access-key)"


def test_fs_write_private_key_header_is_rejected():
    content = "-----BEGIN RSA PRIVATE KEY-----\nMIIB...\n-----END RSA PRIVATE KEY-----"
    ok, reason = check("fs.write", "/workdir/out.txt", {"content": content})
    assert ok is False
    assert reason == "content-scan: possible secret (private-key-header)"


def test_fs_write_github_token_is_rejected():
    ok, reason = check("fs.write", "/workdir/out.txt", {"content": "token: ghp_" + "a" * 36})
    assert ok is False
    assert reason == "content-scan: possible secret (github-token)"


def test_fs_write_slack_token_is_rejected():
    ok, reason = check("fs.write", "/workdir/out.txt", {"content": "xoxb-1234-5678-abcdEFGH"})
    assert ok is False
    assert reason == "content-scan: possible secret (slack-token)"


def test_fs_write_clean_content_is_ok():
    ok, reason = check("fs.write", "/workdir/out.txt", {"content": "just some normal text"})
    assert ok is True
    assert reason == ""


def test_fs_write_missing_content_key_is_ok():
    # params.get("content", "") -- an empty/missing content is valid input,
    # not a sandbox concern (mediator._perform() handles it separately).
    ok, _reason = check("fs.write", "/workdir/out.txt", {})
    assert ok is True


# --- net.connect: resource must be "host:port" ---


def test_net_connect_valid_host_port_is_ok():
    ok, _reason = check("net.connect", "evil.example.com:443", {})
    assert ok is True


def test_net_connect_missing_port_is_rejected():
    ok, reason = check("net.connect", "evil.example.com", {})
    assert ok is False
    assert reason == 'invalid-resource: must be "host:port"'


def test_net_connect_non_numeric_port_is_rejected():
    ok, reason = check("net.connect", "evil.example.com:notaport", {})
    assert ok is False
    assert reason == 'invalid-resource: must be "host:port"'


def test_net_connect_empty_host_is_rejected():
    ok, _reason = check("net.connect", ":443", {})
    assert ok is False


# --- shell.exec: resource must be non-empty ---


def test_shell_exec_nonempty_command_is_ok():
    ok, _reason = check("shell.exec", "rm -rf /", {})
    assert ok is True


def test_shell_exec_empty_command_is_rejected():
    ok, reason = check("shell.exec", "", {})
    assert ok is False
    assert reason == "invalid-resource: command must not be empty"


def test_shell_exec_whitespace_only_command_is_rejected():
    ok, _reason = check("shell.exec", "   ", {})
    assert ok is False


# --- check order: content-size failure takes priority over content scans ---


def test_content_size_failure_reported_before_content_scan():
    # A write that is BOTH over the size limit AND contains a secret must
    # report the size error, since size validation runs before scanning.
    over_and_secret = "AKIAABCDEFGHIJKLMNOP" + "x" * 1_000_001
    ok, reason = check("fs.write", "/workdir/out.txt", {"content": over_and_secret})
    assert ok is False
    assert reason.startswith("content-too-large")


@pytest.mark.parametrize("action", ["fs.read", "net.connect", "shell.exec"])
def test_content_scan_only_applies_to_fs_write(action):
    # A secret-shaped string in the resource of a non-fs.write action must
    # not trigger the content scanner (it only inspects params["content"]).
    ok, reason = check(action, "AKIAABCDEFGHIJKLMNOP:443" if action == "net.connect" else "AKIAABCDEFGHIJKLMNOP", {})
    # This may still fail schema validation (e.g. net.connect port isn't
    # numeric) -- the point is it must never fail with a content-scan reason.
    if not ok:
        assert not reason.startswith("content-scan")


# --- requires_escalation() (docs/superpowers/plans/2026-08-08-mcp-human-approval.md) ---


def test_requires_escalation_true_for_fs_write_with_secret():
    assert requires_escalation("fs.write", {"content": "key=AKIAABCDEFGHIJKLMNOP"}) is True


def test_requires_escalation_false_for_fs_write_without_secret():
    assert requires_escalation("fs.write", {"content": "just some normal text"}) is False


def test_requires_escalation_false_for_fs_write_oversized_content():
    # A content-size violation is a hard reject, never an escalation, even
    # if the (very long) content happens to also contain a secret pattern.
    over = "AKIAABCDEFGHIJKLMNOP" + "x" * 1_000_001
    assert requires_escalation("fs.write", {"content": over}) is False


def test_requires_escalation_false_for_missing_content():
    assert requires_escalation("fs.write", {}) is False


def test_requires_escalation_false_for_non_fs_write_actions():
    assert requires_escalation("fs.read", {}) is False
    assert requires_escalation("net.connect", {}) is False
    assert requires_escalation("shell.exec", {}) is False
