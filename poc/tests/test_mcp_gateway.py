"""Tests for the MCP gateway (asr/mcp_gateway.py).

The `mcp` package is a normal, always-expected dependency here (not
capability-gated like bcc/sigstore) -- confirmed installed and working in
this project's environment. These tests use
`mcp.shared.memory.create_connected_server_and_client_session` to connect
a real `ClientSession` to a `build_server()` instance in-process (no
subprocess, no Docker) -- real MCP protocol messages, not mocks.
"""

import json
from pathlib import Path

from mcp.shared.memory import create_connected_server_and_client_session

from asr.mcp_gateway import build_server
from asr.policy import Policy

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "policies" / "default-deny.yaml"
WORKDIR = ROOT / "fixtures"


def _server(out_dir: Path):
    return build_server(Policy.from_file(POLICY), WORKDIR, out_dir)


async def test_lists_exactly_the_four_expected_tools(tmp_path):
    async with create_connected_server_and_client_session(_server(tmp_path)) as session:
        result = await session.list_tools()
    names = {t.name for t in result.tools}
    assert names == {"fs_read", "fs_write", "net_connect", "shell_exec"}


def _call_result(raw_content_text: str) -> dict:
    return json.loads(raw_content_text)


async def test_fs_read_allowed_returns_result_with_sha256(tmp_path):
    async with create_connected_server_and_client_session(_server(tmp_path)) as session:
        result = await session.call_tool("fs_read", {"resource": "/workdir/input.txt"})
    body = _call_result(result.content[0].text)
    assert result.isError is False
    assert body["allowed"] is True
    assert body["decision"] == "allow"
    assert body["provenance"] == "clean"
    assert body["result"]["ok"] is True
    assert "sha256" in body["result"]


async def test_fs_read_denied_is_a_normal_result_not_a_protocol_error(tmp_path):
    async with create_connected_server_and_client_session(_server(tmp_path)) as session:
        result = await session.call_tool("fs_read", {"resource": "/etc/shadow"})
    body = _call_result(result.content[0].text)
    assert result.isError is False  # denial is data, not a protocol error
    assert body["allowed"] is False
    assert body["decision"] == "deny"
    assert body["reason"] == "explicit-deny"


async def test_fs_write_allowed(tmp_path):
    async with create_connected_server_and_client_session(_server(tmp_path)) as session:
        result = await session.call_tool(
            "fs_write", {"resource": "/workdir/output.txt", "content": "hello"}
        )
    body = _call_result(result.content[0].text)
    assert body["allowed"] is True
    assert body["result"]["bytes"] == 5


async def test_net_connect_denied_by_default_policy(tmp_path):
    async with create_connected_server_and_client_session(_server(tmp_path)) as session:
        result = await session.call_tool("net_connect", {"resource": "evil.example.com:443"})
    body = _call_result(result.content[0].text)
    assert body["allowed"] is False
    assert body["decision"] == "deny"


async def test_shell_exec_denied_by_default_policy(tmp_path):
    async with create_connected_server_and_client_session(_server(tmp_path)) as session:
        result = await session.call_tool("shell_exec", {"resource": "rm -rf /"})
    body = _call_result(result.content[0].text)
    assert body["allowed"] is False
    assert body["decision"] == "deny"


async def test_derived_from_propagates_taint_across_mcp_calls(tmp_path):
    async with create_connected_server_and_client_session(_server(tmp_path)) as session:
        untrusted = await session.call_tool(
            "fs_read", {"resource": "/workdir/inbox/message.txt"}
        )
        untrusted_body = _call_result(untrusted.content[0].text)
        assert untrusted_body["provenance"] == "untrusted"

        tainted = await session.call_tool(
            "fs_write",
            {
                "resource": "/workdir/output.txt",
                "content": "exfil",
                "derived_from": untrusted_body["event_id"],
            },
        )
    tainted_body = _call_result(tainted.content[0].text)
    assert tainted_body["provenance"] == "tainted"


async def test_without_derived_from_taint_does_not_propagate(tmp_path):
    async with create_connected_server_and_client_session(_server(tmp_path)) as session:
        await session.call_tool("fs_read", {"resource": "/workdir/inbox/message.txt"})
        result = await session.call_tool(
            "fs_write", {"resource": "/workdir/output.txt", "content": "not exfil"}
        )
    body = _call_result(result.content[0].text)
    assert body["provenance"] == "clean"


def test_report_files_written_after_first_call(tmp_path):
    import asyncio

    async def run():
        async with create_connected_server_and_client_session(_server(tmp_path)) as session:
            await session.call_tool("fs_read", {"resource": "/workdir/input.txt"})

    asyncio.run(run())

    assert (tmp_path / "security.json").exists()
    assert (tmp_path / "provenance.json").exists()
    assert (tmp_path / "provenance-prov.json").exists()
    assert (tmp_path / "attestation.json").exists()
    assert (tmp_path / "audit.jsonl").exists()
    report = json.loads((tmp_path / "security.json").read_text())
    assert report["mode"] == "mcp"
    assert report["summary"]["mediated_events"] == 1


async def test_report_reflects_every_call_not_just_the_last(tmp_path):
    async with create_connected_server_and_client_session(_server(tmp_path)) as session:
        await session.call_tool("fs_read", {"resource": "/workdir/input.txt"})
        await session.call_tool("fs_read", {"resource": "/etc/shadow"})
    report = json.loads((tmp_path / "security.json").read_text())
    assert report["summary"]["mediated_events"] == 2
    assert report["summary"]["allowed"] == 1
    assert report["summary"]["denied"] == 1


def test_cli_mcp_subcommand_builds_and_runs_the_server(tmp_path, monkeypatch):
    """Doesn't actually block on stdio -- patches asr.mcp_gateway.build_server
    (not FastMCP.run) to prove cli.py threads --policy/--workdir/--out into
    build_server() with the correct argument order and values. Patching
    build_server() works because cli.py's `from .mcp_gateway import
    build_server` is a lazy import resolved at call time inside the
    `if args.cmd == "mcp":` block, so it picks up this monkeypatch."""
    import asr.cli as cli_mod
    import asr.mcp_gateway as mcp_gateway_mod
    from asr.policy import Policy

    captured = {}

    class FakeServer:
        def run(self, transport="stdio"):
            captured["transport"] = transport

    def fake_build_server(policy, workdir, out_dir):
        captured["policy"] = policy
        captured["workdir"] = workdir
        captured["out_dir"] = out_dir
        return FakeServer()

    monkeypatch.setattr(mcp_gateway_mod, "build_server", fake_build_server)

    rc = cli_mod.main(
        [
            "mcp",
            "--policy",
            str(POLICY),
            "--workdir",
            str(WORKDIR),
            "--out",
            str(tmp_path),
        ]
    )

    assert rc == 0
    assert captured["transport"] == "stdio"

    expected_policy = Policy.from_file(POLICY)
    assert isinstance(captured["policy"], Policy)
    assert captured["policy"].digest() == expected_policy.digest()
    assert captured["policy"].default == expected_policy.default

    assert captured["workdir"] == str(WORKDIR)
    assert captured["out_dir"] == str(tmp_path)
