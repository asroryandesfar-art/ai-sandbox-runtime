"""Unit tests for asr/tool_sandbox.py's check() -- pure, no MCP/Mediator
involved. See docs/superpowers/specs/2026-08-06-tool-sandbox-design.md."""

import pytest

from asr.tool_sandbox import check

# --- fs.read / fs.write: resource must be under /workdir/ ---


def test_fs_read_under_workdir_is_ok():
    ok, reason = check("fs.read", "/workdir/input.txt", {})
    assert ok is True
    assert reason == ""


def test_fs_read_outside_workdir_is_rejected():
    ok, reason = check("fs.read", "/etc/shadow", {})
    assert ok is False
    assert reason == "invalid-resource: must be under /workdir/"


def test_fs_write_outside_workdir_is_rejected():
    ok, reason = check("fs.write", "/etc/passwd", {"content": "x"})
    assert ok is False
    assert reason == "invalid-resource: must be under /workdir/"


def test_fs_read_traversal_shaped_but_still_prefixed_passes_schema_check():
    # tool_sandbox only checks the string shape (starts with /workdir/);
    # actual traversal resolution and blocking is mediator._resolve()'s
    # job, unchanged by this plan -- this test documents that boundary.
    ok, _reason = check("fs.read", "/workdir/../../etc/passwd", {})
    assert ok is True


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


# --- check order: schema failures take priority over content scans ---


def test_schema_failure_reported_before_content_scan_would_run():
    # resource is invalid AND content has a secret -- the resource error
    # must win, since schema validation runs first (Global Constraints).
    ok, reason = check("fs.write", "/etc/passwd", {"content": "AKIAABCDEFGHIJKLMNOP"})
    assert ok is False
    assert reason == "invalid-resource: must be under /workdir/"


@pytest.mark.parametrize("action", ["fs.read", "net.connect", "shell.exec"])
def test_content_scan_only_applies_to_fs_write(action):
    # A secret-shaped string in the resource of a non-fs.write action must
    # not trigger the content scanner (it only inspects params["content"]).
    ok, reason = check(action, "AKIAABCDEFGHIJKLMNOP:443" if action == "net.connect" else "AKIAABCDEFGHIJKLMNOP", {})
    # This may still fail schema validation (e.g. net.connect port isn't
    # numeric) -- the point is it must never fail with a content-scan reason.
    if not ok:
        assert not reason.startswith("content-scan")
