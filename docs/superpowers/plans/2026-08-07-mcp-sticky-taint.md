# MCP Session Sticky-Taint Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add opt-in, session-scoped sticky taint to the MCP gateway so PAAC catches indirect prompt injection for real MCP clients that don't set `derived_from` themselves.

**Architecture:** The gateway (`build_server()`) tracks one piece of session state — `last_untrusted_event_id` — and, when the `sticky_taint` flag is on, injects it as a synthetic `derived_from` for any call that lacks an explicit one. The mediator's existing `_input_taint()` then computes the taint, so there are zero changes to `mediator.py`/`permission.py`. Default is OFF, preserving all current behavior and MCP-vs-`run_offline` parity.

**Tech Stack:** Python 3.12, the `mcp` SDK (already a dependency). No new dependencies.

## Global Constraints

- No changes to `mediator.py`, `permission.py`, `policy.py`, `audit.py`, `provenance.py`, `provenance_export.py`, `pdp.py`, or `tool_sandbox.py`. This plan only modifies `asr/mcp_gateway.py` and `asr/cli.py` (plus their tests and docs).
- `build_server()` gains a `sticky_taint: bool = False` keyword parameter. Default **must** be `False`.
- With `sticky_taint=False`, behavior is byte-for-byte identical to today: `last_untrusted_event_id` is never injected. Every existing `test_mcp_gateway.py` test — including the `compromised.json` scenario-parity test — must keep passing unchanged.
- An explicit client-provided `derived_from` **always wins**: it is never overridden by session state.
- Sticky taint is uniform: once the session is tainted, the synthetic link is injected for **any** action lacking an explicit `derived_from`, not only privileged ones.
- The session becomes/stays tainted whenever a mediated call's response `provenance` is `"untrusted"` or `"tainted"`; at that point `last_untrusted_event_id` is set to that response's `event_id`.
- A `tool_sandbox.check()` rejection never reaches the mediator and never updates the taint state (rejects are orthogonal).
- Run all tests with `/usr/bin/python3 -m pytest` from `poc/` (a shell alias redirects bare `python3`/`uv` to an isolated venv missing `mcp`; the explicit interpreter has everything).

---

## File Structure

- **Modify** `poc/asr/mcp_gateway.py` — `build_server()` gains `sticky_taint`, session state, and the `_call()` injection logic.
- **Modify** `poc/tests/test_mcp_gateway.py` — append sticky-taint integration tests (ON, OFF, explicit-wins, clean-session) and the CLI flag-threading test.
- **Modify** `poc/asr/cli.py` — the `mcp` subcommand gains `--sticky-taint`, threaded into `build_server()`.
- **Modify** `poc/docs/poc-design.md` — extend the "MCP gateway" (or add a short "Session sticky-taint") note.
- **Modify** `CHANGELOG.md` — Unreleased entry.

---

## Task 1: Sticky-taint in build_server()

**Files:**
- Modify: `poc/asr/mcp_gateway.py`
- Modify: `poc/tests/test_mcp_gateway.py`

**Interfaces:**
- Consumes: existing `build_server(policy, workdir, out_dir)`, the mediator response dict (which carries `"event_id"` and `"provenance"`), `tool_sandbox_check`.
- Produces: `build_server(policy, workdir, out_dir, sticky_taint: bool = False)` — Task 2's CLI calls this with the flag.

- [ ] **Step 1: Write the failing integration tests**

Append to `poc/tests/test_mcp_gateway.py`:

```python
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
```

- [ ] **Step 2: Run the new tests to verify they fail**

Run: `cd poc && /usr/bin/python3 -m pytest tests/test_mcp_gateway.py -k "sticky or derived_from_is_honored" -v 2>&1 | tail -30`
Expected: `test_sticky_taint_on_propagates_without_explicit_derived_from` and `test_explicit_derived_from_is_honored_under_sticky_taint` FAIL because `build_server()` does not yet accept `sticky_taint` (TypeError: unexpected keyword argument). `test_sticky_taint_off_by_default_leaves_unlinked_write_clean` should already PASS (it uses the existing `_server`, i.e. sticky off). Note: the two `_sticky_server`-based tests will error at the `build_server(..., sticky_taint=True)` call.

- [ ] **Step 3: Add the parameter, session state, and injection logic**

In `poc/asr/mcp_gateway.py`, change the `build_server` signature from:
```python
def build_server(policy: Policy, workdir: str | Path, out_dir: str | Path):
    """Build (but do not run) an MCP server exposing fs_read/fs_write/
    net_connect/shell_exec, all mediated by one Mediator instance that
    lives for as long as the returned server does."""
```
to:
```python
def build_server(policy: Policy, workdir: str | Path, out_dir: str | Path, sticky_taint: bool = False):
    """Build (but do not run) an MCP server exposing fs_read/fs_write/
    net_connect/shell_exec, all mediated by one Mediator instance that
    lives for as long as the returned server does.

    sticky_taint (default False): when True, once this session reads
    untrusted data, every subsequent action lacking an explicit
    derived_from is linked back to the session's last untrusted event, so
    the mediator's own taint propagation marks it tainted. This makes PAAC
    catch indirect prompt injection for real MCP clients that never set
    derived_from themselves. Off by default so behavior and
    MCP-vs-run_offline parity are unchanged. An explicit client-provided
    derived_from always wins. See
    docs/superpowers/specs/2026-08-07-mcp-sticky-taint-design.md.
    """
```

Immediately after `mediator = Mediator(policy, audit, provenance, workdir)`, add the session-taint state (a one-element list so the nested `_call` closure can mutate it):
```python
    # Session-scoped sticky-taint state (see build_server docstring). Held
    # in a one-element list so the nested async _call closure can rebind it.
    last_untrusted_event_id: list[int | None] = [None]
```

Change the `_call` function's mediated-path (the part after the reject block) from:
```python
        req = ToolRequest(action=action, resource=resource, params=params, derived_from=derived_from)
        resp = mediator.handle(req)
        _refresh_report()
        return resp
```
to:
```python
        effective_derived_from = derived_from
        if effective_derived_from is None and sticky_taint and last_untrusted_event_id[0] is not None:
            effective_derived_from = last_untrusted_event_id[0]

        req = ToolRequest(action=action, resource=resource, params=params, derived_from=effective_derived_from)
        resp = mediator.handle(req)
        if resp.get("provenance") in ("untrusted", "tainted"):
            last_untrusted_event_id[0] = resp["event_id"]
        _refresh_report()
        return resp
```

Also add a sentence to the module docstring's `derived_from` paragraph (the one starting "derived_from mirrors ToolRequest.derived_from exactly...") at its end:
```
When build_server(sticky_taint=True), the gateway additionally injects a
synthetic derived_from -- the session's last untrusted event -- for any
call without an explicit one, so PAAC catches injection for clients that
don't thread derived_from. Off by default; see build_server().
```

- [ ] **Step 4: Run the new tests to verify they pass**

Run: `cd poc && /usr/bin/python3 -m pytest tests/test_mcp_gateway.py -k "sticky or derived_from_is_honored" -v 2>&1 | tail -30`
Expected: all 4 PASS.

- [ ] **Step 5: Run the full project test suite to check for regressions**

Run: `cd poc && /usr/bin/python3 -m pytest 2>&1 | tail -5`
Expected: previous pass count (187) + 4 new = 191 passed, 0 failed, same 9 skipped. Every pre-existing `test_mcp_gateway.py` test — especially the `compromised.json` scenario-parity test — must still pass unchanged (the default is off).

- [ ] **Step 6: Lint**

Run: `cd poc && ruff check --fix asr/mcp_gateway.py tests/test_mcp_gateway.py && flake8 --max-line-length=200 asr/mcp_gateway.py tests/test_mcp_gateway.py`
Expected: no new errors.

- [ ] **Step 7: Commit**

```bash
cd /home/asrory/ai-sandbox-runtime
git add poc/asr/mcp_gateway.py poc/tests/test_mcp_gateway.py
git commit -m "mcp: add opt-in session sticky-taint to build_server()"
```

---

## Task 2: `--sticky-taint` CLI flag

**Files:**
- Modify: `poc/asr/cli.py`
- Modify: `poc/tests/test_mcp_gateway.py`

**Interfaces:**
- Consumes: `build_server(policy, workdir, out_dir, sticky_taint=...)` (Task 1).
- Produces: `asr mcp --sticky-taint` on the command line.

- [ ] **Step 1: Add the flag to the `mcp` subparser**

In `poc/asr/cli.py`, after the existing `mcp_cmd.add_argument("--out", ...)` line, add:
```python
    mcp_cmd.add_argument(
        "--sticky-taint",
        action="store_true",
        help="propagate taint across a session automatically: once an untrusted "
        "file is read, later actions without an explicit derived_from are treated "
        "as tainted (default off; for real MCP clients that don't thread derived_from)",
    )
```

- [ ] **Step 2: Thread it into `build_server()`**

In `poc/asr/cli.py`, in the `if args.cmd == "mcp":` block, change:
```python
        policy = Policy.from_file(args.policy)
        server = build_server(policy, args.workdir, args.out)
        server.run(transport="stdio")
        return 0
```
to:
```python
        policy = Policy.from_file(args.policy)
        server = build_server(policy, args.workdir, args.out, sticky_taint=args.sticky_taint)
        server.run(transport="stdio")
        return 0
```

- [ ] **Step 3: Write the flag-threading test**

Append to `poc/tests/test_mcp_gateway.py`:
```python
def test_cli_mcp_sticky_taint_flag_threads_into_build_server(tmp_path, monkeypatch):
    # Patch build_server to capture the sticky_taint value cli.py passes,
    # without starting a real stdio server. Same approach as the existing
    # --policy/--workdir/--out threading test.
    import asr.mcp_gateway as mcp_gateway_mod

    captured = {}

    def fake_build_server(policy, workdir, out_dir, sticky_taint=False):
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
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `cd poc && /usr/bin/python3 -m pytest tests/test_mcp_gateway.py::test_cli_mcp_sticky_taint_flag_threads_into_build_server -v 2>&1 | tail -15`
Expected: PASS. (Note: `cli.py`'s `from .mcp_gateway import build_server` is a lazy import inside the `mcp` handler, so patching `asr.mcp_gateway.build_server` before calling `main()` is picked up — same reason the existing `--policy`/`--workdir`/`--out` test works.)

- [ ] **Step 5: Run the full suite**

Run: `cd poc && /usr/bin/python3 -m pytest 2>&1 | tail -5`
Expected: 191 (from Task 1) + 1 new = 192 passed, 0 failed, same 9 skipped.

- [ ] **Step 6: Lint**

Run: `cd poc && ruff check --fix asr/cli.py tests/test_mcp_gateway.py && flake8 --max-line-length=200 asr/cli.py tests/test_mcp_gateway.py`
Expected: no new errors.

- [ ] **Step 7: Commit**

```bash
cd /home/asrory/ai-sandbox-runtime
git add poc/asr/cli.py poc/tests/test_mcp_gateway.py
git commit -m "mcp: add --sticky-taint CLI flag"
```

---

## Task 3: Documentation

**Files:**
- Modify: `poc/docs/poc-design.md`
- Modify: `CHANGELOG.md`

- [ ] **Step 1: Add a "Session sticky-taint" note to poc-design.md**

In `poc/docs/poc-design.md`, immediately after the `## Tool sandbox` section (before whatever section follows it), add:

```markdown
## Session sticky-taint (MCP, opt-in)

`asr mcp --sticky-taint` (or `build_server(..., sticky_taint=True)`, default
**off**) makes PAAC work for real MCP clients that never thread
`derived_from`. Today taint propagates only along explicit `derived_from`
links; a client like Claude Desktop won't set them, so the signature
attack PAAC exists to catch -- read a poisoned `/workdir/inbox/**` message,
then write/exfiltrate -- goes undetected through the gateway.

With the flag on, the gateway tracks the session's last untrusted event and
injects it as a synthetic `derived_from` for any call without an explicit
one, so the mediator's existing `_input_taint()` marks the downstream
action tainted. It is **sticky for the whole session** (reading clean data
afterward does not cleanse it) and **uniform** (applies to any un-linked
action, not just privileged ones) -- matching PAAC's "conservative
over-approximation" stance: once the agent's context has ingested the
poisoned message, everything it does afterward is suspect.

Off by default so behavior and MCP-vs-`run_offline` parity are unchanged;
an explicit client-provided `derived_from` always wins. No changes to
`mediator.py`/`permission.py` -- the gateway only chooses which
`derived_from` to pass. See
docs/superpowers/specs/2026-08-07-mcp-sticky-taint-design.md.
```

- [ ] **Step 2: Run the full test suite and record the passed count**

Run: `cd poc && /usr/bin/python3 -m pytest 2>&1 | tail -5`
Expected: 0 failed, same 9 skipped. Write down the exact `N passed` — Step 3 needs it.

- [ ] **Step 3: Update CHANGELOG.md**

In `CHANGELOG.md`, under `## [Unreleased]`, add to `### Added` (after the `asr/tool_sandbox.py` bullet):
```markdown
- `asr mcp --sticky-taint` (`build_server(..., sticky_taint=True)`, default
  off): opt-in session-scoped taint propagation so PAAC catches indirect
  prompt injection for real MCP clients that don't set `derived_from`. The
  gateway injects the session's last untrusted event id as a synthetic
  `derived_from`; the mediator's existing `_input_taint()` does the rest.
  No changes to `mediator.py`/`permission.py`; default off preserves
  MCP-vs-`run_offline` parity.
```

Update the test-coverage bullet's count with the exact number from Step 2 (it currently reads "187 unit/integration tests (was 160)"):
```markdown
- <N from Step 2> unit/integration tests (was 160): ... plus the MCP
  gateway's session sticky-taint tests (on/off, explicit-derived_from
  wins, clean-session-stays-clean, CLI flag threading).
```

- [ ] **Step 4: Commit**

```bash
cd /home/asrory/ai-sandbox-runtime
git add poc/docs/poc-design.md CHANGELOG.md
git commit -m "docs: document MCP session sticky-taint"
```

---

## Final check (after all tasks)

- [ ] Run `cd poc && /usr/bin/python3 -m pytest 2>&1 | tail -5` one more time — 0 failed.
- [ ] Run `cd poc && ruff check asr/mcp_gateway.py asr/cli.py tests/test_mcp_gateway.py` — clean.
- [ ] Run `git log --oneline -3` — three feature/doc commits from this plan, in order.
- [ ] Confirm `git status --short` is clean.
