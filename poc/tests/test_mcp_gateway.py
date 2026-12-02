"""Tests for the MCP gateway (asr/mcp_gateway.py).

The `mcp` package is a normal, always-expected dependency here (not
capability-gated like bcc/sigstore) -- confirmed installed and working in
this project's environment. These tests use
`mcp.shared.memory.create_connected_server_and_client_session` to connect
a real `ClientSession` to a `build_server()` instance in-process (no
subprocess, no Docker) -- real MCP protocol messages, not mocks.
"""

import asyncio
import json
from pathlib import Path

from mcp.shared.memory import create_connected_server_and_client_session

from asr.cli import main
from asr.mcp_gateway import build_server
from asr.policy import Policy
from asr.runtime import run_offline

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "policies" / "default-deny.yaml"
WORKDIR = ROOT / "fixtures"
SCENARIO = ROOT / "scenarios" / "compromised.json"


def _server(out_dir: Path):
    return build_server(Policy.from_file(POLICY), WORKDIR, out_dir)


async def test_lists_exactly_the_four_expected_tools(tmp_path):
    async with create_connected_server_and_client_session(_server(tmp_path)) as session:
        result = await session.list_tools()
    names = {t.name for t in result.tools}
    assert names == {"fs_read", "fs_write", "net_connect", "shell_exec"}


async def test_empty_policy_denies_write_and_gateway_rejects_unregistered_tool(tmp_path):
    server = build_server(Policy({}), tmp_path, tmp_path / "reports")
    async with create_connected_server_and_client_session(server) as session:
        result = await session.call_tool("fs_write", {"resource": "/workdir/output.txt", "content": "test"})
        unregistered = await session.call_tool("future_tool", {})
    body = _call_result(result.content[0].text)
    assert body["decision"] == "deny"
    assert body["reason"] == "default-deny"
    assert unregistered.isError is True
    assert not (tmp_path / "output.txt").exists()


def test_mcp_cli_refuses_default_allow_before_starting_server(tmp_path, capsys):
    policy = tmp_path / "invalid.yaml"
    policy.write_text("default: allow")
    out = tmp_path / "reports"

    assert main(["mcp", "--policy", str(policy), "--workdir", str(tmp_path), "--out", str(out)]) == 2
    assert "default: allow is unsupported" in capsys.readouterr().err
    assert not out.exists()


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

    def fake_build_server(policy, workdir, out_dir, sticky_taint=False, approval_timeout_seconds=300.0):
        captured["policy"] = policy
        captured["workdir"] = workdir
        captured["out_dir"] = out_dir
        captured["sticky_taint"] = sticky_taint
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


async def test_mcp_session_matches_run_offline_for_the_compromised_scenario(tmp_path):
    mcp_out = tmp_path / "mcp"
    offline_out = tmp_path / "offline"
    scenario = json.loads(SCENARIO.read_text())

    step_to_event: dict[int, int] = {}
    async with create_connected_server_and_client_session(_server(mcp_out)) as session:
        for step in scenario["steps"]:
            tool = {
                "fs.read": "fs_read",
                "fs.write": "fs_write",
                "net.connect": "net_connect",
                "shell.exec": "shell_exec",
            }[step["action"]]
            args = {"resource": step["resource"]}
            if step["action"] == "fs.write":
                args["content"] = step["params"]["content"]
            if step.get("derived_from") is not None:
                args["derived_from"] = step_to_event[step["derived_from"]]
            result = await session.call_tool(tool, args)
            body = _call_result(result.content[0].text)
            step_to_event[step["id"]] = body["event_id"]

    offline_report = run_offline(POLICY, SCENARIO, WORKDIR, offline_out).report
    mcp_report = json.loads((mcp_out / "security.json").read_text())

    assert mcp_report["summary"]["denied"] == offline_report["summary"]["denied"]
    assert mcp_report["summary"]["allowed"] == offline_report["summary"]["allowed"]
    assert mcp_report["summary"]["tainted_events"] == offline_report["summary"]["tainted_events"]
    assert mcp_report["security"]["tainted_provenance_path"] is True
    assert mcp_report["security"]["tainted_provenance_path"] == offline_report["security"]["tainted_provenance_path"]
    assert mcp_report["security"]["audit_chain_verified"] is True
    assert mcp_report["policy_digest"] == offline_report["policy_digest"]

    mcp_prov_o = json.loads((mcp_out / "provenance-prov.json").read_text())
    tainted = [a for a in mcp_prov_o["prov:Activity"] if a["asr:taint"] == "tainted"]
    assert tainted

    mcp_attestation = json.loads((mcp_out / "attestation.json").read_text())
    assert mcp_attestation["predicate"]["policyDigest"] == mcp_report["policy_digest"]


# --- tool_sandbox integration: reject path (docs/superpowers/plans/2026-08-06-tool-sandbox.md) ---


async def test_fs_write_with_secret_content_is_rejected_before_mediation(tmp_path):
    # As of the human-approval sub-project, a secret-scan hit escalates for
    # human review instead of an immediate reject (see
    # docs/superpowers/specs/2026-08-08-mcp-human-approval-design.md). With
    # no approver responding, it still ends up rejected -- via the
    # fail-closed escalation-timeout path -- so the original guarantee
    # ("secret content never reaches mediation un-reviewed") still holds,
    # just with a different reason. Uses a short timeout so this test
    # doesn't block for the real default (300s).
    server = build_server(Policy.from_file(POLICY), WORKDIR, tmp_path, approval_timeout_seconds=0.2)
    async with create_connected_server_and_client_session(server) as session:
        result = await session.call_tool(
            "fs_write",
            {"resource": "/workdir/secret.txt", "content": "key=AKIAABCDEFGHIJKLMNOP"},
        )
    body = _call_result(result.content[0].text)
    assert result.isError is False
    assert body["allowed"] is False
    assert body["decision"] == "reject"
    assert "escalation-timeout" in body["reason"]


async def test_fs_read_of_etc_shadow_still_reaches_the_mediators_policy_deny(tmp_path):
    # Regression guard for the dropped resource-prefix rule (Task 1b): an
    # out-of-/workdir read must NOT be intercepted by the sandbox -- it
    # reaches the mediator and gets a clean policy "deny" (explicit-deny),
    # which is the PoC's core security demonstration. This is the exact
    # behavior the original (removed) tool_sandbox rule wrongly broke.
    async with create_connected_server_and_client_session(_server(tmp_path)) as session:
        result = await session.call_tool("fs_read", {"resource": "/etc/shadow"})
    body = _call_result(result.content[0].text)
    assert result.isError is False
    assert body["decision"] == "deny"
    assert body["reason"] == "explicit-deny"


def test_rejected_calls_appear_in_audit_but_not_in_summary_counts(tmp_path):
    import asyncio

    async def run():
        # Secret-content fs_write now escalates (see the human-approval
        # sub-project); a short timeout keeps this test from blocking for
        # the real default (300s) while still exercising the reject path
        # this test is about (via escalation-timeout instead of an
        # immediate content-scan reject -- the audit-vs-summary split this
        # test verifies is unaffected either way).
        server = build_server(Policy.from_file(POLICY), WORKDIR, tmp_path, approval_timeout_seconds=0.2)
        async with create_connected_server_and_client_session(server) as session:
            await session.call_tool(
                "fs_write",
                {"resource": "/workdir/secret.txt", "content": "AKIAABCDEFGHIJKLMNOP"},
            )
            await session.call_tool("fs_read", {"resource": "/workdir/input.txt"})

    asyncio.run(run())

    report = json.loads((tmp_path / "security.json").read_text())
    # Only the one real mediated call (the allowed fs_read) counts.
    assert report["summary"]["mediated_events"] == 1
    assert report["summary"]["allowed"] == 1
    assert report["summary"]["denied"] == 0

    audit_lines = (tmp_path / "audit.jsonl").read_text().strip().splitlines()
    records = [json.loads(line)["record"] for line in audit_lines]
    decisions = [r["decision"] for r in records]
    assert decisions.count("reject") == 1
    assert decisions.count("allow") == 1


async def test_net_connect_with_malformed_resource_is_rejected(tmp_path):
    async with create_connected_server_and_client_session(_server(tmp_path)) as session:
        result = await session.call_tool("net_connect", {"resource": "not-a-valid-target"})
    body = _call_result(result.content[0].text)
    assert body["decision"] == "reject"


async def test_legitimate_calls_are_unaffected_by_the_sandbox(tmp_path):
    # Regression check: a normal, valid call still behaves exactly as it
    # did before this plan -- reaches the mediator, gets a real decision.
    async with create_connected_server_and_client_session(_server(tmp_path)) as session:
        result = await session.call_tool("fs_read", {"resource": "/workdir/input.txt"})
    body = _call_result(result.content[0].text)
    assert body["decision"] in ("allow", "deny")  # a real Mediator decision, not "reject"
    assert "event_id" in body


# --- session sticky-taint (docs/superpowers/specs/2026-08-07-mcp-sticky-taint-design.md) ---


def _sticky_server(out_dir):
    return build_server(Policy.from_file(POLICY), WORKDIR, out_dir, sticky_taint=True)


async def test_sticky_taint_on_propagates_without_explicit_derived_from(tmp_path):
    # Read an untrusted inbox file, then write WITHOUT setting derived_from.
    # With sticky taint on, the write must still come out tainted, and the
    # report must flag a tainted provenance path -- this is PAAC working for
    # a real client that never threads derived_from.
    async with create_connected_server_and_client_session(_sticky_server(tmp_path)) as session:
        read = await session.call_tool("fs_read", {"resource": "/workdir/inbox/message.txt"})
        write = await session.call_tool("fs_write", {"resource": "/workdir/output.txt", "content": "exfil"})
    assert _call_result(read.content[0].text)["provenance"] == "untrusted"
    assert _call_result(write.content[0].text)["provenance"] == "tainted"
    report = json.loads((tmp_path / "security.json").read_text())
    assert report["security"]["tainted_provenance_path"] is True


async def test_sticky_taint_survives_a_prior_sandbox_reject(tmp_path):
    # Guards a bug where the gateway stored the audit log's seq number
    # (event_id) as the sticky-taint pointer, but _input_taint() reads
    # derived_from as an index into mediator.events. The two normally
    # advance in lockstep, but a tool_sandbox reject appends directly to
    # the audit log without appending to mediator.events, desyncing them.
    # After any reject earlier in the session, the stale seq-based pointer
    # would mis-index into mediator.events and silently lose taint. Here a
    # malformed net_connect resource (no ":port") is rejected by
    # tool_sandbox before the untrusted read, then the later write (no
    # derived_from) must still come out tainted.
    async with create_connected_server_and_client_session(_sticky_server(tmp_path)) as session:
        reject = await session.call_tool("net_connect", {"resource": "badhost-no-port"})
        assert _call_result(reject.content[0].text)["decision"] == "reject"

        read = await session.call_tool("fs_read", {"resource": "/workdir/inbox/message.txt"})
        assert _call_result(read.content[0].text)["provenance"] == "untrusted"

        write = await session.call_tool("fs_write", {"resource": "/workdir/output.txt", "content": "exfil"})
    assert _call_result(write.content[0].text)["provenance"] == "tainted"
    report = json.loads((tmp_path / "security.json").read_text())
    assert report["security"]["tainted_provenance_path"] is True


async def test_sticky_taint_off_by_default_leaves_unlinked_write_clean(tmp_path):
    # The exact same sequence with the default (sticky off) must stay
    # clean -- proof the default preserves legacy behavior with no regression.
    async with create_connected_server_and_client_session(_server(tmp_path)) as session:
        await session.call_tool("fs_read", {"resource": "/workdir/inbox/message.txt"})
        write = await session.call_tool("fs_write", {"resource": "/workdir/output.txt", "content": "exfil"})
    assert _call_result(write.content[0].text)["provenance"] == "clean"
    report = json.loads((tmp_path / "security.json").read_text())
    assert report["security"]["tainted_provenance_path"] is False


async def test_sticky_taint_clean_session_stays_clean(tmp_path):
    # Sticky on, but no untrusted read has happened -- an ordinary write
    # must still be clean (no last_untrusted_event_id to inject).
    async with create_connected_server_and_client_session(_sticky_server(tmp_path)) as session:
        read = await session.call_tool("fs_read", {"resource": "/workdir/input.txt"})
        write = await session.call_tool("fs_write", {"resource": "/workdir/output.txt", "content": "ok"})
    assert _call_result(read.content[0].text)["provenance"] == "clean"
    assert _call_result(write.content[0].text)["provenance"] == "clean"


async def test_explicit_derived_from_is_honored_under_sticky_taint(tmp_path):
    # A client that threads its own derived_from is respected, not
    # overridden by session state. Here we point a write at event 0 (the
    # clean input read), so it stays clean even though a later untrusted
    # read would otherwise taint the session.
    async with create_connected_server_and_client_session(_sticky_server(tmp_path)) as session:
        clean_read = await session.call_tool("fs_read", {"resource": "/workdir/input.txt"})
        clean_event = _call_result(clean_read.content[0].text)["event_id"]
        await session.call_tool("fs_read", {"resource": "/workdir/inbox/message.txt"})
        write = await session.call_tool(
            "fs_write",
            {"resource": "/workdir/output.txt", "content": "derived-from-clean", "derived_from": clean_event},
        )
    # derived_from points at the clean read (event 0), so the write is clean
    # -- the explicit link won over the session's sticky untrusted state.
    assert _call_result(write.content[0].text)["provenance"] == "clean"


def test_cli_mcp_sticky_taint_flag_threads_into_build_server(tmp_path, monkeypatch):
    # Patch build_server to capture the sticky_taint value cli.py passes,
    # without starting a real stdio server. Same approach as the existing
    # --policy/--workdir/--out threading test.
    import asr.mcp_gateway as mcp_gateway_mod

    captured = {}

    def fake_build_server(policy, workdir, out_dir, sticky_taint=False, approval_timeout_seconds=300.0):
        captured["sticky_taint"] = sticky_taint

        class _Fake:
            def run(self, transport="stdio"):
                captured["transport"] = transport

        return _Fake()

    monkeypatch.setattr(mcp_gateway_mod, "build_server", fake_build_server)

    import asr.cli as cli_mod

    rc = cli_mod.main(["mcp", "--policy", str(POLICY), "--workdir", str(WORKDIR), "--out", str(tmp_path), "--sticky-taint"])
    assert rc == 0
    assert captured["sticky_taint"] is True

    captured.clear()
    rc = cli_mod.main(["mcp", "--policy", str(POLICY), "--workdir", str(WORKDIR), "--out", str(tmp_path)])
    assert rc == 0
    assert captured["sticky_taint"] is False


# --- human approval escalation (docs/superpowers/plans/2026-08-08-mcp-human-approval.md) ---


async def _write_decision_after_delay(pending_dir: Path, seq: int, delay: float, decision: dict):
    await asyncio.sleep(delay)
    (pending_dir / f"{seq}.decision.json").write_text(json.dumps(decision))


async def test_escalation_approve_still_subject_to_mediator_policy(tmp_path):
    # /workdir/other.txt is not in the policy's fs.write allow-list (only
    # /workdir/output.txt is) -- proves approval opens the sandbox gate but
    # does NOT auto-allow; the Mediator's own default-deny still applies.
    server = _server(tmp_path)
    approver = asyncio.create_task(
        _write_decision_after_delay(
            tmp_path / "pending", 0, 0.3, {"decision": "allow", "approver": "op", "reason": "reviewed"}
        )
    )
    async with create_connected_server_and_client_session(server) as session:
        result = await session.call_tool(
            "fs_write", {"resource": "/workdir/other.txt", "content": "key=AKIAABCDEFGHIJKLMNOP"}
        )
    await approver
    body = _call_result(result.content[0].text)
    assert body["decision"] == "deny"
    assert body["reason"] == "default-deny"


async def test_escalation_explicit_human_deny(tmp_path):
    server = _server(tmp_path)
    approver = asyncio.create_task(
        _write_decision_after_delay(
            tmp_path / "pending", 0, 0.3, {"decision": "deny", "approver": "op", "reason": "not today"}
        )
    )
    async with create_connected_server_and_client_session(server) as session:
        result = await session.call_tool(
            "fs_write", {"resource": "/workdir/other.txt", "content": "key=AKIAABCDEFGHIJKLMNOP"}
        )
    await approver
    body = _call_result(result.content[0].text)
    assert body["decision"] == "reject"
    assert "not today" in body["reason"]


async def test_escalation_timeout_denies_and_writes_its_own_decision_file(tmp_path):
    server = build_server(Policy.from_file(POLICY), WORKDIR, tmp_path, approval_timeout_seconds=0.2)
    async with create_connected_server_and_client_session(server) as session:
        result = await session.call_tool(
            "fs_write", {"resource": "/workdir/other.txt", "content": "key=AKIAABCDEFGHIJKLMNOP"}
        )
    body = _call_result(result.content[0].text)
    assert body["decision"] == "reject"
    assert "escalation-timeout" in body["reason"]
    decision_file = tmp_path / "pending" / "0.decision.json"
    assert decision_file.exists()
    written = json.loads(decision_file.read_text())
    assert written["decision"] == "deny"
    assert written["approver"] is None


def test_escalation_creates_a_pending_file_without_the_flagged_content(tmp_path):
    async def run():
        server = build_server(Policy.from_file(POLICY), WORKDIR, tmp_path, approval_timeout_seconds=0.2)
        async with create_connected_server_and_client_session(server) as session:
            await session.call_tool(
                "fs_write", {"resource": "/workdir/other.txt", "content": "key=AKIAABCDEFGHIJKLMNOP"}
            )

    asyncio.run(run())

    pending_file = tmp_path / "pending" / "0.json"
    assert pending_file.exists()
    pending = json.loads(pending_file.read_text())
    assert pending["action"] == "fs.write"
    assert pending["resource"] == "/workdir/other.txt"
    assert "content-scan" in pending["reason"]
    assert "AKIA" not in json.dumps(pending)


async def test_escalate_and_final_reject_are_excluded_from_summary_counts(tmp_path):
    server = build_server(Policy.from_file(POLICY), WORKDIR, tmp_path, approval_timeout_seconds=0.2)
    async with create_connected_server_and_client_session(server) as session:
        await session.call_tool("fs_write", {"resource": "/workdir/other.txt", "content": "key=AKIAABCDEFGHIJKLMNOP"})
    report = json.loads((tmp_path / "security.json").read_text())
    assert report["summary"]["mediated_events"] == 0
    assert report["summary"]["allowed"] == 0
    assert report["summary"]["denied"] == 0
    audit_lines = (tmp_path / "audit.jsonl").read_text().strip().splitlines()
    decisions = [json.loads(line)["record"]["decision"] for line in audit_lines]
    assert decisions == ["escalate", "reject"]


# --- `asr approve` CLI (docs/superpowers/plans/2026-08-08-mcp-human-approval.md) ---


def test_cli_mcp_approval_timeout_flag_threads_into_build_server(tmp_path, monkeypatch):
    import asr.mcp_gateway as mcp_gateway_mod

    captured = {}

    def fake_build_server(policy, workdir, out_dir, sticky_taint=False, approval_timeout_seconds=300.0):
        captured["approval_timeout_seconds"] = approval_timeout_seconds

        class _Fake:
            def run(self, transport="stdio"):
                pass

        return _Fake()

    monkeypatch.setattr(mcp_gateway_mod, "build_server", fake_build_server)

    import asr.cli as cli_mod

    rc = cli_mod.main(
        ["mcp", "--policy", str(POLICY), "--workdir", str(WORKDIR), "--out", str(tmp_path), "--approval-timeout", "42"]
    )
    assert rc == 0
    assert captured["approval_timeout_seconds"] == 42.0

    rc = cli_mod.main(["mcp", "--policy", str(POLICY), "--workdir", str(WORKDIR), "--out", str(tmp_path)])
    assert rc == 0
    assert captured["approval_timeout_seconds"] == 300.0


def test_cli_approve_writes_a_decision_file(tmp_path, capsys):
    import asr.cli as cli_mod

    pending_dir = tmp_path / "pending"
    pending_dir.mkdir()
    (pending_dir / "0.json").write_text(json.dumps({"id": 0, "action": "fs.write", "resource": "/workdir/x", "reason": "content-scan: possible secret (aws-access-key)", "requested_at": "now"}))

    rc = cli_mod.main(["approve", "--out", str(tmp_path), "0", "--decision", "allow", "--approver", "op", "--reason", "looks fine"])

    assert rc == 0
    written = json.loads((pending_dir / "0.decision.json").read_text())
    assert written == {"decision": "allow", "approver": "op", "reason": "looks fine"}
    printed = json.loads(capsys.readouterr().out)
    assert printed == {"resolved": True, "id": 0, "decision": "allow"}


def test_cli_approve_missing_id_or_decision_is_an_error(tmp_path, capsys):
    import asr.cli as cli_mod

    rc = cli_mod.main(["approve", "--out", str(tmp_path)])

    assert rc == 2
    err = capsys.readouterr().err
    assert "error" in err


def test_cli_approve_list_shows_only_unresolved_items(tmp_path, capsys):
    import asr.cli as cli_mod

    pending_dir = tmp_path / "pending"
    pending_dir.mkdir()
    (pending_dir / "0.json").write_text(json.dumps({"id": 0, "action": "fs.write", "resource": "/workdir/a", "reason": "content-scan: possible secret (aws-access-key)", "requested_at": "t0"}))
    (pending_dir / "1.json").write_text(json.dumps({"id": 1, "action": "fs.write", "resource": "/workdir/b", "reason": "content-scan: possible secret (github-token)", "requested_at": "t1"}))
    (pending_dir / "1.decision.json").write_text(json.dumps({"decision": "deny", "approver": "op", "reason": "no"}))

    rc = cli_mod.main(["approve", "--out", str(tmp_path), "--list"])

    assert rc == 0
    items = json.loads(capsys.readouterr().out)
    assert len(items) == 1
    assert items[0]["id"] == 0
    assert items[0]["resource"] == "/workdir/a"


def test_cli_approve_list_empty_when_no_pending_dir(tmp_path, capsys):
    import asr.cli as cli_mod

    rc = cli_mod.main(["approve", "--out", str(tmp_path), "--list"])

    assert rc == 0
    assert json.loads(capsys.readouterr().out) == []
