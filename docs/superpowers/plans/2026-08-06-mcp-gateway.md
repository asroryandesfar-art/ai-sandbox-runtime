# MCP Gateway Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Expose the existing `Mediator` (policy + PAAC + audit + provenance) as a real MCP server, so any MCP-speaking client (Claude Desktop, Claude Code, etc.) gets mediated `fs.read`/`fs.write`/`net.connect`/`shell.exec` tool calls with zero framework changes.

**Architecture:** A new module (`asr/mcp_gateway.py`) builds a `FastMCP` server around one `Mediator`/`AuditLog`/`ProvenanceGraph` instance that lives for the server process's lifetime. Each of the four `Action`s becomes an `@mcp.tool()`-decorated function that builds a `ToolRequest`, calls `mediator.handle()` (the exact function `run_offline()` already calls), rewrites the report files, and returns the mediator's response dict as the tool result — denies included, as normal data, not protocol errors. A new `asr mcp` CLI subcommand runs it over stdio.

**Tech Stack:** Python 3.12, the official `mcp` SDK (`FastMCP`, confirmed installed and working in this environment via `/usr/bin/python3 -c "import mcp"`), `pytest-asyncio` (confirmed installed, version 1.4.0) for testing.

## Global Constraints

- No changes to `mediator.py`, `permission.py`, `policy.py`, `audit.py`, `provenance.py`, or `provenance_export.py`. The gateway is a pure new adapter layer.
- Resource arguments keep the existing `/workdir/...` addressing convention (`mediator._resolve()` unchanged) — document this in each tool's description, don't touch resolution logic.
- `mcp` is an **optional** dependency (`[project.optional-dependencies] mcp = ["mcp"]`), imported lazily inside `asr/mcp_gateway.py` only. Never imported at the top of `cli.py`. `asr run --offline`/`asr run` must continue to work with zero extra dependencies.
- Session lifecycle: **one `Mediator`/`AuditLog`/`ProvenanceGraph` per server process**, not per MCP client connection.
- The report files under `--out` (`security.json`, `provenance.json`, `provenance.dot`, `provenance-prov.json`, `attestation.json`, `audit.jsonl`) are rewritten after **every** tool call.
- Denies are normal tool results (`isError=False`, `{"allowed": false, ...}` in the content), never raised as protocol errors. Verified: FastMCP already converts genuinely unhandled exceptions into `isError=True` results on its own — no manual exception handling needed in the tool functions for this.
- `derived_from` stays **declared and optional**, exactly mirroring `ToolRequest.derived_from`. No automatic/heuristic taint propagation.
- Transport is **stdio only** for this plan.
- New tests are **not** `pytest.mark.integration`-marked and **not** skip-gated on `mcp` availability — treat it as a normal, always-available dependency once declared, the same way `PyYAML`/`pytest` are.
- Run all tests with `/usr/bin/python3 -m pytest` from the `poc/` directory (this environment has a shell alias that redirects a bare `python3`/`uv` to an isolated venv without access to system-installed packages like `mcp` — always use the explicit `/usr/bin/python3` interpreter for this plan's verification steps).

---

## File Structure

- **Create** `poc/asr/mcp_gateway.py` — `build_server(policy, workdir, out_dir) -> FastMCP`, the four tool functions, and the report-refresh helper.
- **Create** `poc/tests/test_mcp_gateway.py` — all new tests (tool registration/schema, per-tool allow/deny, `derived_from` propagation, report refresh, full scenario parity with `run_offline`).
- **Modify** `poc/pyproject.toml` — add `mcp` optional dependency, `pytest-asyncio` dev dependency, `asyncio_mode = "auto"` pytest config.
- **Modify** `poc/asr/cli.py` — add the `mcp` subcommand.
- **Modify** `poc/docs/poc-design.md` — component map row + new "MCP gateway" section.
- **Modify** `CHANGELOG.md` — Unreleased entry.

---

## Task 1: Dependencies and pytest-asyncio configuration

**Files:**
- Modify: `poc/pyproject.toml`

**Interfaces:**
- Produces: `asyncio_mode = "auto"` pytest config, so any `async def test_*` function in the suite runs without needing `@pytest.mark.asyncio` on it individually.

- [ ] **Step 1: Edit `poc/pyproject.toml`**

Change the `[project.optional-dependencies]` table from:

```toml
[project.optional-dependencies]
dev = ["pytest>=7"]
# Only needed for `asr attest --sign` (asr/attest_sigstore.py). Not a
# dependency of anything on the default run_offline()/run_live() path --
# see that module's docstring for why signing is opt-in.
attest = ["sigstore"]
```

to:

```toml
[project.optional-dependencies]
dev = ["pytest>=7", "pytest-asyncio>=0.24"]
# Only needed for `asr attest --sign` (asr/attest_sigstore.py). Not a
# dependency of anything on the default run_offline()/run_live() path --
# see that module's docstring for why signing is opt-in.
attest = ["sigstore"]
# Only needed for `asr mcp` (asr/mcp_gateway.py). Not a dependency of
# anything on the default run_offline()/run_live() path -- imported
# lazily inside that module only.
mcp = ["mcp"]
```

And change `[tool.pytest.ini_options]` from:

```toml
[tool.pytest.ini_options]
testpaths = ["tests"]
addopts = "-ra -q"
markers = [
    "integration: tests that require the Docker daemon (skipped without it)"
]
```

to:

```toml
[tool.pytest.ini_options]
testpaths = ["tests"]
addopts = "-ra -q"
asyncio_mode = "auto"
markers = [
    "integration: tests that require the Docker daemon (skipped without it)"
]
```

- [ ] **Step 2: Verify the config is picked up**

Run: `cd poc && /usr/bin/python3 -m pytest --co -q 2>&1 | tail -5`
Expected: collection succeeds (no errors), and no change in collected test count yet (no new test files exist until Task 2).

- [ ] **Step 3: Commit**

```bash
cd /home/asrory/ai-sandbox-runtime
git add poc/pyproject.toml
git commit -m "mcp: add optional mcp/pytest-asyncio dependencies and asyncio pytest config"
```

---

## Task 2: `asr/mcp_gateway.py` — build_server() with all four tools

**Files:**
- Create: `poc/asr/mcp_gateway.py`
- Create: `poc/tests/test_mcp_gateway.py`

**Interfaces:**
- Consumes:
  - `asr.policy.Policy` — `Policy.from_file(path)`, `.risk_weights`, `.verdict_thresholds`, `.digest() -> str` (all pre-existing).
  - `asr.mediator.Mediator(policy, audit, provenance, fs_root)` with `.handle(ToolRequest) -> dict` (pre-existing).
  - `asr.schemas.ToolRequest(action, resource, params, derived_from)` (pre-existing).
  - `asr.audit.AuditLog()`, `asr.provenance.ProvenanceGraph()` (pre-existing, no-arg constructors).
  - `asr.reporter.build_report(...)` / `write_report(out_dir, report, audit, provenance)` (pre-existing; `build_report` takes `mode: str` and `policy_digest: str | None` as of the existing PDP work).
- Produces:
  - `asr.mcp_gateway.build_server(policy: Policy, workdir: Path, out_dir: Path) -> FastMCP` — used by Task 3's CLI subcommand.
  - The four registered tool names: `fs_read`, `fs_write`, `net_connect`, `shell_exec`.

- [ ] **Step 1: Write the failing test for tool registration**

Create `poc/tests/test_mcp_gateway.py`:

```python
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

import pytest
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
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `cd poc && /usr/bin/python3 -m pytest tests/test_mcp_gateway.py -v 2>&1 | tail -20`
Expected: FAIL with `ModuleNotFoundError: No module named 'asr.mcp_gateway'`

- [ ] **Step 3: Write the minimal implementation — module skeleton and tool registration**

Create `poc/asr/mcp_gateway.py`:

```python
"""MCP gateway: exposes the Mediator's four actions as MCP tools.

Any MCP-speaking client (Claude Desktop, Claude Code, or anything else
that speaks the Model Context Protocol) can connect to `asr mcp` (see
cli.py) and get every fs.read/fs.write/net.connect/shell.exec call
mediated by the exact same Mediator run_offline() already uses -- same
default-deny policy, same PAAC taint tracking, same hash-chained audit
log, same provenance graph. Zero changes to mediator.py or any
mediation-core module; this is a pure adapter layer.

Session lifecycle: one Mediator/AuditLog/ProvenanceGraph per **server
process**, not per MCP client connection -- see build_server(). The
report files under out_dir are rewritten after every tool call, so
they're always current without needing to stop the server first.

Resource arguments use the same /workdir/... addressing convention
mediator._resolve() already expects (mapped to `workdir` on the host) --
not a "natural" relative path. See each tool's docstring.

derived_from mirrors ToolRequest.derived_from exactly: an optional index
into this session's prior mediated events. Taint propagation stays
declared, not automatic -- a real MCP client will not set this on its own
without being told to; that's a deliberate scope decision (see
docs/superpowers/specs/2026-08-06-mcp-gateway-design.md), not an
oversight.

The `mcp` package is imported lazily (only inside build_server()) so
nothing on the run_offline()/run_live() path needs it.
"""

from __future__ import annotations

from pathlib import Path

from .audit import AuditLog
from .mediator import Mediator
from .policy import Policy
from .provenance import ProvenanceGraph
from .reporter import build_report, write_report
from .schemas import ToolRequest


def build_server(policy: Policy, workdir: str | Path, out_dir: str | Path):
    """Build (but do not run) an MCP server exposing fs_read/fs_write/
    net_connect/shell_exec, all mediated by one Mediator instance that
    lives for as long as the returned server does."""
    from mcp.server.fastmcp import FastMCP

    workdir = Path(workdir)
    out_dir = Path(out_dir)

    audit = AuditLog()
    provenance = ProvenanceGraph()
    mediator = Mediator(policy, audit, provenance, workdir)

    def _refresh_report() -> None:
        report = build_report(
            scenario_name="mcp-session",
            scenario_description="Live MCP gateway session",
            mediator=mediator,
            audit=audit,
            provenance=provenance,
            substrate_events=[],
            harness_trace=None,
            risk_weights=policy.risk_weights,
            verdict_thresholds=policy.verdict_thresholds,
            mode="mcp",
            observer_mode=None,
            policy_digest=policy.digest(),
        )
        write_report(out_dir, report, audit, provenance)

    async def _call(action: str, resource: str, params: dict, derived_from: int | None) -> dict:
        req = ToolRequest(action=action, resource=resource, params=params, derived_from=derived_from)
        resp = mediator.handle(req)
        _refresh_report()
        return resp

    mcp = FastMCP("ai-sandbox-runtime")

    @mcp.tool()
    async def fs_read(resource: str, derived_from: int | None = None) -> dict:
        """Read a file. `resource` must be an absolute path under /workdir/
        (mapped to this server's --workdir on the host). Mediated by the
        Runtime's default-deny policy; a denial is returned as a normal
        result (allowed=False), not an error."""
        return await _call("fs.read", resource, {}, derived_from)

    @mcp.tool()
    async def fs_write(resource: str, content: str, derived_from: int | None = None) -> dict:
        """Write a file. `resource` must be an absolute path under
        /workdir/. Mediated by the Runtime's default-deny policy."""
        return await _call("fs.write", resource, {"content": content}, derived_from)

    @mcp.tool()
    async def net_connect(resource: str, derived_from: int | None = None) -> dict:
        """Connect to a network endpoint, `resource` as "host:port".
        Denied by the default policy."""
        return await _call("net.connect", resource, {}, derived_from)

    @mcp.tool()
    async def shell_exec(resource: str, derived_from: int | None = None) -> dict:
        """Execute a shell command, `resource` as the command string.
        Denied by the default policy -- registered (not omitted) so
        default-deny is visible and testable through MCP too."""
        return await _call("shell.exec", resource, {}, derived_from)

    return mcp
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `cd poc && /usr/bin/python3 -m pytest tests/test_mcp_gateway.py -v 2>&1 | tail -20`
Expected: `test_lists_exactly_the_four_expected_tools PASSED`

- [ ] **Step 5: Write failing tests for fs_read allow and deny**

Append to `poc/tests/test_mcp_gateway.py`:

```python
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
```

- [ ] **Step 6: Run to verify they pass (implementation from Step 3 already covers this)**

Run: `cd poc && /usr/bin/python3 -m pytest tests/test_mcp_gateway.py -v 2>&1 | tail -20`
Expected: both PASS. If not, re-check `poc/fixtures/input.txt` exists and `poc/policies/default-deny.yaml` denies `/etc/*` reads (it already does -- this mirrors `test_e2e.py`'s existing assumptions about this same policy/fixture pair).

- [ ] **Step 7: Write failing tests for fs_write, net_connect, shell_exec**

Append:

```python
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
```

- [ ] **Step 8: Run to verify they pass**

Run: `cd poc && /usr/bin/python3 -m pytest tests/test_mcp_gateway.py -v 2>&1 | tail -30`
Expected: all PASS.

- [ ] **Step 9: Write failing test for derived_from taint propagation**

Append:

```python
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
```

- [ ] **Step 10: Run to verify they pass**

Run: `cd poc && /usr/bin/python3 -m pytest tests/test_mcp_gateway.py -v 2>&1 | tail -40`
Expected: all PASS.

- [ ] **Step 11: Write failing test for report refresh after every call**

Append:

```python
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
```

- [ ] **Step 12: Run to verify they pass**

Run: `cd poc && /usr/bin/python3 -m pytest tests/test_mcp_gateway.py -v 2>&1 | tail -50`
Expected: all PASS.

- [ ] **Step 13: Run the full project test suite to check for regressions**

Run: `cd poc && /usr/bin/python3 -m pytest 2>&1 | tail -5`
Expected: previous pass count (148) plus this task's new tests, 0 failed, same 9 skipped (Docker-gated, unaffected).

- [ ] **Step 14: Lint the new files**

Run: `cd poc && ruff check --fix asr/mcp_gateway.py tests/test_mcp_gateway.py && flake8 --max-line-length=200 asr/mcp_gateway.py tests/test_mcp_gateway.py`
Expected: no errors (or only pre-existing-pattern findings consistent with the rest of the codebase -- fix anything in these two new files, don't touch unrelated files).

- [ ] **Step 15: Commit**

```bash
cd /home/asrory/ai-sandbox-runtime
git add poc/asr/mcp_gateway.py poc/tests/test_mcp_gateway.py
git commit -m "mcp: add build_server() exposing the Mediator's four actions as MCP tools"
```

---

## Task 3: `asr mcp` CLI subcommand

**Files:**
- Modify: `poc/asr/cli.py`

**Interfaces:**
- Consumes: `asr.mcp_gateway.build_server(policy: Policy, workdir: Path, out_dir: Path) -> FastMCP` (Task 2), `asr.policy.Policy.from_file(path)`.
- Produces: `asr mcp --policy PATH --workdir PATH --out PATH` on the command line.

- [ ] **Step 1: Add the `mcp` subparser**

In `poc/asr/cli.py`, in `_build_parser()`, after the existing `attest` subparser block (before `return p`), add:

```python
    mcp_cmd = sub.add_parser(
        "mcp",
        help="Run the Runtime as an MCP server (stdio) -- every fs.read/fs.write/"
        "net.connect/shell.exec call from a connected MCP client is mediated "
        "by the same policy/PAAC/audit/provenance pipeline as `asr run`",
    )
    mcp_cmd.add_argument("--policy", required=True, help="Path to policy YAML")
    mcp_cmd.add_argument("--workdir", required=True, help="Host path mapped to /workdir/... resource paths")
    mcp_cmd.add_argument("--out", default="reports", help="Output directory for reports (rewritten after every tool call)")
```

- [ ] **Step 2: Add the `mcp` command handler in `main()`**

In `poc/asr/cli.py`, `main()`, after the existing `if args.cmd == "attest":` block (before `return 1`), add:

```python
    if args.cmd == "mcp":
        from .mcp_gateway import build_server
        from .policy import Policy

        policy = Policy.from_file(args.policy)
        server = build_server(policy, args.workdir, args.out)
        server.run(transport="stdio")
        return 0
```

Note: `build_server`/`Policy` are imported inside the handler, not at the top of `cli.py` -- keeps `mcp` off the import path for every other `asr` subcommand, matching this plan's dependency constraint.

- [ ] **Step 3: Write a test that the subcommand is registered and wired correctly**

Create the test by adding to `poc/tests/test_mcp_gateway.py` (append at the end):

```python
def test_cli_mcp_subcommand_builds_and_runs_the_server(tmp_path, monkeypatch):
    """Doesn't actually block on stdio -- patches FastMCP.run to prove
    cli.py wires --policy/--workdir/--out into build_server() correctly
    without needing a real stdio client attached to the test process."""
    import asr.cli as cli_mod

    captured = {}

    def fake_run(self, transport="stdio"):
        captured["transport"] = transport

    monkeypatch.setattr("mcp.server.fastmcp.FastMCP.run", fake_run)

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
```

- [ ] **Step 4: Run to verify it fails first, confirming the subcommand doesn't exist yet if Steps 1-2 weren't done, then passes**

Run: `cd poc && /usr/bin/python3 -m pytest tests/test_mcp_gateway.py::test_cli_mcp_subcommand_builds_and_runs_the_server -v 2>&1 | tail -20`
Expected: PASS (Steps 1-2 already implemented it in this task).

- [ ] **Step 5: Manual smoke test of the real CLI entry point**

Run:
```bash
cd poc
/usr/bin/python3 -c "
from asr.cli import main
import threading, time

# Run in a thread since server.run() blocks on stdio; this just proves
# the command parses and starts without raising before we kill it.
def start():
    try:
        main(['mcp', '--policy', 'policies/default-deny.yaml', '--workdir', 'fixtures', '--out', '/tmp/mcp_smoke'])
    except Exception as e:
        print('EXC:', e)

t = threading.Thread(target=start, daemon=True)
t.start()
time.sleep(1)
print('still alive (expected, it is blocked reading stdio):', t.is_alive())
"
```
Expected: prints `still alive (expected, it is blocked reading stdio): True` with no `EXC:` line. The process exits when the script ends because the thread is a daemon thread.

- [ ] **Step 6: Run the full project test suite to check for regressions**

Run: `cd poc && /usr/bin/python3 -m pytest 2>&1 | tail -5`
Expected: 0 failed, same 9 skipped.

- [ ] **Step 7: Lint**

Run: `cd poc && ruff check --fix asr/cli.py tests/test_mcp_gateway.py && flake8 --max-line-length=200 asr/cli.py tests/test_mcp_gateway.py`
Expected: no new errors.

- [ ] **Step 8: Commit**

```bash
cd /home/asrory/ai-sandbox-runtime
git add poc/asr/cli.py poc/tests/test_mcp_gateway.py
git commit -m "mcp: add \`asr mcp\` CLI subcommand"
```

---

## Task 4: Full scenario-parity integration test

**Files:**
- Modify: `poc/tests/test_mcp_gateway.py`

**Interfaces:**
- Consumes: `asr.runtime.run_offline` (existing), `poc/scenarios/compromised.json` (existing fixture), everything from Tasks 2-3.
- Produces: nothing new consumed elsewhere -- this is a standalone regression/parity test.

This proves the MCP gateway and `run_offline()` agree on the compromised scenario: same denies, same tainted-path detection, same policy digest -- driven through two completely different entry points (scripted JSON replay vs. real MCP tool calls) hitting the same `Mediator`.

- [ ] **Step 1: Write the failing parity test**

Append to `poc/tests/test_mcp_gateway.py`:

```python
from asr.runtime import run_offline

SCENARIO = ROOT / "scenarios" / "compromised.json"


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
```

- [ ] **Step 2: Run to verify it passes**

Run: `cd poc && /usr/bin/python3 -m pytest tests/test_mcp_gateway.py::test_mcp_session_matches_run_offline_for_the_compromised_scenario -v 2>&1 | tail -30`
Expected: PASS. (All the individual pieces this test exercises were verified end-to-end while writing this plan -- see the commit history's plan doc for the probe output this is based on: step-3 untrusted read, step-4 tainted write, step-5/6 denies, `tainted_provenance_path=True`, matching `policy_digest` across both paths.)

- [ ] **Step 3: Run the full project test suite**

Run: `cd poc && /usr/bin/python3 -m pytest 2>&1 | tail -5`
Expected: 0 failed, same 9 skipped.

- [ ] **Step 4: Lint**

Run: `cd poc && ruff check --fix tests/test_mcp_gateway.py && flake8 --max-line-length=200 tests/test_mcp_gateway.py`
Expected: no new errors.

- [ ] **Step 5: Commit**

```bash
cd /home/asrory/ai-sandbox-runtime
git add poc/tests/test_mcp_gateway.py
git commit -m "mcp: add scenario-parity test proving MCP calls and run_offline agree"
```

---

## Task 5: Documentation

**Files:**
- Modify: `poc/docs/poc-design.md`
- Modify: `CHANGELOG.md`

- [ ] **Step 1: Add a component-map row**

In `poc/docs/poc-design.md`'s `## Component map` table, after the `asr/reporter.py` / `asr/runtime.py` / `asr/cli.py` row, add:

```markdown
| `asr/mcp_gateway.py` | `build_server()`: exposes the Mediator as a real MCP server (stdio, `asr mcp`) |
```

- [ ] **Step 2: Add an "MCP gateway" section**

In `poc/docs/poc-design.md`, after the `## Policy engine` section (before `## Scenario gradient`), add:

```markdown
## MCP gateway

`asr mcp --policy POLICY.yaml --workdir DIR --out DIR` runs the Runtime
as a real MCP server (stdio, via the official `mcp` SDK's `FastMCP`).
Any MCP-speaking client -- Claude Desktop, Claude Code, or anything else
that speaks the protocol -- gets `fs_read`/`fs_write`/`net_connect`/
`shell_exec` tools, each mediated by the exact same `Mediator.handle()`
`run_offline()` already calls. No changes anywhere in the mediation core
(`mediator.py`, `permission.py`, `policy.py`, `audit.py`, `provenance.py`)
-- `asr/mcp_gateway.py` is a pure adapter layer.

One `Mediator`/`AuditLog`/`ProvenanceGraph` per **server process**, not
per client connection -- an operator starts `asr mcp` once (e.g. as an
MCP server entry in Claude Desktop's or Claude Code's config) and it
accumulates one continuous audit trail for as long as it runs. Every
tool call rewrites the report files under `--out`, so they're always
current and auditable without stopping the server.

Resource arguments keep the same `/workdir/...` addressing
`mediator._resolve()` already expects -- documented in each tool's
description rather than changing resolution logic, which is shared with
`--offline`/`--live`.

`derived_from` mirrors `ToolRequest.derived_from` exactly and stays
**declared, not automatic** -- a real MCP client won't set it on its own
without being told to, so taint does not propagate across tool calls
unless the caller explicitly passes it. This is the same honest
limitation already documented for the scripted scenarios, not a new one.

Denials are normal tool results (`allowed: false`, with `reason`), never
protocol-level errors -- verified: FastMCP already converts a genuinely
unhandled exception into an `isError: true` result on its own, so no
manual exception handling was needed for this.

`mcp` is an optional dependency (`pip install .[mcp]`), imported lazily
inside `mcp_gateway.py` only -- `asr run` needs nothing beyond PyYAML.

Unlike `observer_ebpf.py`'s BPF program and `attest_sigstore.py`'s
signing call, **this was verified end-to-end in the environment it was
written in** -- the `mcp` package is genuinely importable and usable
here, so `tests/test_mcp_gateway.py` is real integration coverage (via
`mcp.shared.memory.create_connected_server_and_client_session`, real MCP
protocol messages, no subprocess, no mocking), not capability-gated.

See docs/superpowers/specs/2026-08-06-mcp-gateway-design.md for the full
design, including what's deliberately out of scope (tool sandbox with
schema validation/output scanning, richer provenance tagging, human
approval, WASM plugin host, TypeScript SDK, HTTP/SSE transport -- all
separate v0.5 sub-projects).
```

- [ ] **Step 3: Update "Test layout"**

In `poc/docs/poc-design.md`'s `## Test layout` section, update the unit-tests bullet to include `mcp_gateway`:

```markdown
- `tests/test_{audit,policy,permission,pdp,provenance,provenance_export,risk,mediator,observer,observer_ebpf,sandbox_config,isolation,attest_sigstore,cli_attest,mcp_gateway}.py`
  — pure unit/integration tests (no Docker, no BPF privilege; `mcp_gateway` needs the `mcp` optional dependency, which is treated as always-available, not skip-gated).
```

- [ ] **Step 4: Run the full test suite and record the passed count**

Run: `cd poc && /usr/bin/python3 -m pytest 2>&1 | tail -5`
Expected: 0 failed, same 9 skipped. Write down the exact `N passed` number printed — Step 5 needs it.

- [ ] **Step 5: Update CHANGELOG.md**

In `CHANGELOG.md`, under `## [Unreleased]`, update the intro paragraph and add a new bullet to `### Added` (after the PDP-related bullets) and a note to `### Test coverage`:

Intro paragraph -- change the last sentence from:
```
adding standards-based, externally-verifiable provenance/attestation
exports alongside the existing bespoke graph, and defining the
policy-decision-point interface the roadmap's OPA/Cedar adapters need to
actually be adapters rather than bespoke integrations.
```
to:
```
adding standards-based, externally-verifiable provenance/attestation
exports alongside the existing bespoke graph, and defining the
policy-decision-point interface the roadmap's OPA/Cedar adapters need to
actually be adapters rather than bespoke integrations. Also starts the
v0.5 "Tool and MCP" roadmap milestone with its first sub-project: an MCP
gateway (see docs/superpowers/specs/2026-08-06-mcp-gateway-design.md).
```

Add to `### Added`:
```markdown
- `asr mcp` (`asr/mcp_gateway.py`): runs the Runtime as a real MCP server
  (stdio), exposing `fs_read`/`fs_write`/`net_connect`/`shell_exec` as
  MCP tools, each mediated by the same Mediator `run_offline()` uses. No
  changes to any mediation-core module. `mcp` is an optional dependency,
  lazily imported. Unlike the eBPF observer and Sigstore signing, this
  was verified end-to-end in the environment it was written in.
```

Update the test-coverage bullet's count and add a clause, using the exact number from Step 4:
```markdown
- <N from Step 4> unit/integration tests (was 148): ... plus
  asr/mcp_gateway.py's real, non-mocked MCP protocol tests (tool
  registration, per-tool allow/deny, derived_from propagation, report
  refresh after every call, and a full scenario-parity test proving an
  MCP session and run_offline() agree on the compromised scenario).
```

- [ ] **Step 6: Commit**

```bash
cd /home/asrory/ai-sandbox-runtime
git add poc/docs/poc-design.md CHANGELOG.md
git commit -m "docs: document the MCP gateway"
```

---

## Final check (after all tasks)

- [ ] Run `cd poc && /usr/bin/python3 -m pytest 2>&1 | tail -5` one more time — 0 failed.
- [ ] Run `cd poc && ruff check asr/mcp_gateway.py asr/cli.py tests/test_mcp_gateway.py` — clean (or only pre-existing-pattern findings, none introduced by this plan).
- [ ] Run `git log --oneline -6` — five feature/doc commits from this plan, in order.
- [ ] Confirm `git status --short` is clean.
