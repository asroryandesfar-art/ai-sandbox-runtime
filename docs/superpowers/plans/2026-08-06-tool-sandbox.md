# Tool Sandbox Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add schema validation and content/secret scanning in front of the MCP gateway's four tools (`fs_read`/`fs_write`/`net_connect`/`shell_exec`), so malformed input and obvious secrets never reach `mediator.handle()`.

**Architecture:** A new pure function, `asr/tool_sandbox.check(action, resource, params) -> (bool, str)`, mirroring `Policy.allows()`'s `(bool, reason)` shape. `mcp_gateway.py`'s `_call()` helper runs it before constructing a `ToolRequest`; a failure is logged directly to the gateway's existing `AuditLog` (decision `"reject"`, distinct from the mediator's own `"deny"`) and returned to the client without ever calling `mediator.handle()`.

**Tech Stack:** Python 3.12, stdlib `re` only (no new dependencies).

## Global Constraints

- No changes to `mediator.py`, `permission.py`, `policy.py`, `audit.py`, `provenance.py`, `provenance_export.py`, `pdp.py`. This plan only creates `asr/tool_sandbox.py` and modifies `asr/mcp_gateway.py`.
- `check()` is pure: synchronous, no I/O, no imports beyond stdlib `re` (post-revision -- see the next bullet; the original draft also imported `asr.mediator.WORKDIR_PREFIX`, now removed).
- **Revised 2026-08-07** (see `docs/superpowers/specs/2026-08-06-tool-sandbox-design.md` "Revision"): the `fs_read`/`fs_write` "resource must start with `/workdir`" schema rule was **dropped** — it harmfully intercepted `/etc/shadow` reads that the mediator already handles as a clean `explicit-deny`, and its stated traversal-`SecurityError` rationale was false. `check()` no longer imports or references `WORKDIR_PREFIX`. Out-of-`/workdir` paths stay the mediator/policy's job.
- Check order inside `check()` is deterministic: for `fs_write`, content-size validation first, then content scanning, patterns checked in the table order below, first match wins. (Non-`fs_write` actions have only their own single shape rule.)
- A `check()` failure never constructs a `ToolRequest` and never calls `mediator.handle()`. The rejection is logged via `audit.append({...})` directly (the same `AuditLog` instance `build_server()` already owns), with `"decision": "reject"` -- never `"deny"`, so it's never conflated with a policy decision.
- Rejected calls do **not** appear in `mediator.events` or the provenance graph, so `summary.allowed`/`summary.denied`/`summary.mediated_events` stay a pure reflection of policy decisions. `audit.jsonl` is the complete record (includes rejects); `security.json`'s summary counts do not.
- `_refresh_report()` still runs after a reject, same as after any mediated call.
- Every existing MCP gateway test must keep passing unchanged -- this plan adds a check in front of the mediator, it does not alter mediator behavior.

Exact values used throughout this plan (verified by running the real code against this project's fixtures before this plan was written):

```
MAX_CONTENT_BYTES = 1_000_000

_SECRET_PATTERNS = [
    ("aws-access-key", r"AKIA[0-9A-Z]{16}"),
    ("private-key-header", r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ("github-token", r"gh[pousr]_[A-Za-z0-9]{36,}"),
    ("slack-token", r"xox[baprs]-[A-Za-z0-9-]+"),
]
```

(The original draft imported `WORKDIR_PREFIX` from `asr.mediator` for the
`fs_read`/`fs_write` prefix rule; that rule and import were removed in
Task 1b — see the "Revised 2026-08-07" note above.)

---

## File Structure

- **Create** `poc/asr/tool_sandbox.py` — `check(action, resource, params) -> tuple[bool, str]` and its two private helpers.
- **Create** `poc/tests/test_tool_sandbox.py` — unit tests for `check()`, no MCP/Mediator involved.
- **Modify** `poc/asr/mcp_gateway.py` — wire `check()` into `_call()`.
- **Modify** `poc/tests/test_mcp_gateway.py` — integration tests for the reject path through the real MCP protocol, plus a regression check.
- **Modify** `poc/docs/poc-design.md` — component map row + a "Tool sandbox" section.
- **Modify** `CHANGELOG.md` — Unreleased entry.

---

## Task 1: `asr/tool_sandbox.py` — the check() function

**Files:**
- Create: `poc/asr/tool_sandbox.py`
- Create: `poc/tests/test_tool_sandbox.py`

**Interfaces:**
- Consumes: `asr.mediator.WORKDIR_PREFIX` (existing constant, value `"/workdir"`).
- Produces: `asr.tool_sandbox.check(action: str, resource: str, params: dict) -> tuple[bool, str]` — used by Task 2. `True, ""` means the request may proceed; `False, "<reason>"` means it must not, with `<reason>` describing exactly which rule failed.

- [ ] **Step 1: Write the failing tests**

Create `poc/tests/test_tool_sandbox.py`:

```python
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
    ok, reason = check("fs.read", "/workdir/../../etc/passwd", {})
    assert ok is True


# --- fs.write: content size limit ---


def test_fs_write_content_within_limit_is_ok():
    ok, reason = check("fs.write", "/workdir/out.txt", {"content": "hello"})
    assert ok is True


def test_fs_write_content_too_large_is_rejected():
    big = "x" * 2_000_000
    ok, reason = check("fs.write", "/workdir/out.txt", {"content": big})
    assert ok is False
    assert reason == "content-too-large: 2000000 bytes > 1000000 limit"


def test_fs_write_content_at_exact_limit_is_ok():
    exact = "x" * 1_000_000
    ok, reason = check("fs.write", "/workdir/out.txt", {"content": exact})
    assert ok is True


def test_fs_write_content_one_byte_over_limit_is_rejected():
    over = "x" * 1_000_001
    ok, reason = check("fs.write", "/workdir/out.txt", {"content": over})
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
    ok, reason = check("fs.write", "/workdir/out.txt", {})
    assert ok is True


# --- net.connect: resource must be "host:port" ---


def test_net_connect_valid_host_port_is_ok():
    ok, reason = check("net.connect", "evil.example.com:443", {})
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
    ok, reason = check("net.connect", ":443", {})
    assert ok is False


# --- shell.exec: resource must be non-empty ---


def test_shell_exec_nonempty_command_is_ok():
    ok, reason = check("shell.exec", "rm -rf /", {})
    assert ok is True


def test_shell_exec_empty_command_is_rejected():
    ok, reason = check("shell.exec", "", {})
    assert ok is False
    assert reason == "invalid-resource: command must not be empty"


def test_shell_exec_whitespace_only_command_is_rejected():
    ok, reason = check("shell.exec", "   ", {})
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
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd poc && /usr/bin/python3 -m pytest tests/test_tool_sandbox.py -v 2>&1 | tail -20`
Expected: FAIL with `ModuleNotFoundError: No module named 'asr.tool_sandbox'`

- [ ] **Step 3: Write the implementation**

Create `poc/asr/tool_sandbox.py`:

```python
"""Tool sandbox: schema validation and content scanning in front of the
Mediator, for the MCP gateway's four tools.

docs/superpowers/specs/2026-08-06-tool-sandbox-design.md is the design.
Two independent problems this closes, without touching mediator.py or
permission.py:

  1. A resource shaped like a path-traversal attempt
     (/workdir/../../etc/passwd) passes the /workdir/ prefix check policy
     rules match against, gets allowed by policy, and only then hits
     mediator._resolve()'s traversal guard -- which raises an uncaught
     SecurityError. The write/read never happens (real damage is
     prevented), but the failure surfaces as a generic isError from
     FastMCP's automatic exception handling instead of a clean, audited
     decision. Note: check() only validates the resource *shape* (does it
     start with /workdir/); mediator._resolve() is still what actually
     blocks a traversal attempt like /workdir/../../etc/passwd, since
     that string does start with /workdir/. The two are complementary,
     not duplicates.
  2. Nothing inspects fs.write's content for secrets before it's written.

check() runs before mediator.handle() and mirrors Policy.allows()'s
(bool, reason) shape by convention. A False result means the caller
(asr/mcp_gateway.py's _call()) never constructs a ToolRequest or calls
the mediator at all.
"""

from __future__ import annotations

import re

from .mediator import WORKDIR_PREFIX

MAX_CONTENT_BYTES = 1_000_000

_SECRET_PATTERNS = [
    ("aws-access-key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("private-key-header", re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("github-token", re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}")),
    ("slack-token", re.compile(r"xox[baprs]-[A-Za-z0-9-]+")),
]


def _validate_schema(action: str, resource: str, params: dict) -> tuple[bool, str]:
    if action in ("fs.read", "fs.write") and not resource.startswith(WORKDIR_PREFIX):
        return False, f"invalid-resource: must be under {WORKDIR_PREFIX}/"

    if action == "fs.write":
        content = params.get("content", "")
        size = len(content.encode("utf-8"))
        if size > MAX_CONTENT_BYTES:
            return False, f"content-too-large: {size} bytes > {MAX_CONTENT_BYTES} limit"

    if action == "net.connect":
        if ":" not in resource:
            return False, 'invalid-resource: must be "host:port"'
        host, port = resource.rsplit(":", 1)
        if not host or not port.isdigit():
            return False, 'invalid-resource: must be "host:port"'

    if action == "shell.exec" and not resource.strip():
        return False, "invalid-resource: command must not be empty"

    return True, ""


def _scan_content(action: str, params: dict) -> tuple[bool, str]:
    if action != "fs.write":
        return True, ""
    content = params.get("content", "")
    for name, pattern in _SECRET_PATTERNS:
        if pattern.search(content):
            return False, f"content-scan: possible secret ({name})"
    return True, ""


def check(action: str, resource: str, params: dict) -> tuple[bool, str]:
    """True + empty reason if the request may proceed to the Mediator;
    False + a specific reason otherwise. Pure, synchronous, no I/O."""
    ok, reason = _validate_schema(action, resource, params)
    if not ok:
        return ok, reason
    return _scan_content(action, params)
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd poc && /usr/bin/python3 -m pytest tests/test_tool_sandbox.py -v 2>&1 | tail -40`
Expected: all tests PASS (25 tests -- 22 plain functions plus one
`@pytest.mark.parametrize` function with 3 cases).

- [ ] **Step 5: Run the full project test suite to check for regressions**

Run: `cd poc && /usr/bin/python3 -m pytest 2>&1 | tail -5`
Expected: previous pass count (160) plus 25 new tests = 185 passed, 0 failed, same 9 skipped.

- [ ] **Step 6: Lint**

Run: `cd poc && ruff check --fix asr/tool_sandbox.py tests/test_tool_sandbox.py && flake8 --max-line-length=200 asr/tool_sandbox.py tests/test_tool_sandbox.py`
Expected: no errors.

- [ ] **Step 7: Commit**

```bash
cd /home/asrory/ai-sandbox-runtime
git add poc/asr/tool_sandbox.py poc/tests/test_tool_sandbox.py
git commit -m "tool-sandbox: add check() -- schema validation + secret scanning"
```

---

## Task 1b: Drop the fs.read/fs.write resource-prefix rule (correction)

**Why this task exists:** Task 1 shipped a `fs.read`/`fs.write` schema rule
"`resource` must start with `WORKDIR_PREFIX`". Wiring it into the gateway
(Task 2) proved it harmful and its rationale false — see the plan's Global
Constraints "Revised 2026-08-07" note and the spec's "Revision" section.
This task removes that one rule and the tests that asserted it. Everything
else in `tool_sandbox.py` (content-size limit, secret scanning,
`net.connect` `host:port`, `shell.exec` non-empty) stays.

**Files:**
- Modify: `poc/asr/tool_sandbox.py`
- Modify: `poc/tests/test_tool_sandbox.py`

**Interfaces:**
- Produces: same `check(action, resource, params) -> tuple[bool, str]`
  signature, with the `fs.read`/`fs.write` resource-prefix branch removed.
  After this task, a `fs.read`/`fs.write` with any resource string passes
  `check()` on the resource dimension (content-size and content-scan still
  apply to `fs.write`); the mediator/policy decides the resource.

- [ ] **Step 1: Update the failing tests first**

In `poc/tests/test_tool_sandbox.py`:

Delete these three tests entirely (they assert the dropped rule):
- `test_fs_read_outside_workdir_is_rejected`
- `test_fs_write_outside_workdir_is_rejected`
- `test_fs_read_traversal_shaped_but_still_prefixed_passes_schema_check`

Replace `test_fs_read_under_workdir_is_ok` (its name now implies a rule
that no longer exists) with a broader version that documents the new
contract:

```python
def test_fs_read_any_resource_passes_check_resource_is_policys_job():
    # tool_sandbox no longer gates fs.read/fs.write on resource shape --
    # out-of-/workdir paths (e.g. /etc/shadow) are the mediator/policy's
    # job (they reach a clean explicit-deny). check() only concerns itself
    # with content size and secrets for writes; a read always passes here.
    assert check("fs.read", "/workdir/input.txt", {}) == (True, "")
    assert check("fs.read", "/etc/shadow", {}) == (True, "")
```

Replace `test_schema_failure_reported_before_content_scan_would_run` (it
used an out-of-`/workdir` resource to prove schema-beats-scan; that path no
longer fails schema) with a version that proves the surviving ordering —
content-size beats content-scan:

```python
def test_content_size_failure_reported_before_content_scan():
    # A write that is BOTH over the size limit AND contains a secret must
    # report the size error, since size validation runs before scanning.
    over_and_secret = "AKIAABCDEFGHIJKLMNOP" + "x" * 1_000_001
    ok, reason = check("fs.write", "/workdir/out.txt", {"content": over_and_secret})
    assert ok is False
    assert reason.startswith("content-too-large")
```

- [ ] **Step 2: Run the updated tests to verify they fail**

Run: `cd poc && /usr/bin/python3 -m pytest tests/test_tool_sandbox.py -v 2>&1 | tail -20`
Expected: `test_fs_read_any_resource_passes_check_resource_is_policys_job` FAILS (today `check("fs.read", "/etc/shadow", {})` returns `(False, "invalid-resource: ...")`, not `(True, "")`); the two deleted tests are gone; `test_content_size_failure_reported_before_content_scan` PASSES already (size check already runs first).

- [ ] **Step 3: Remove the rule from `tool_sandbox.py`**

In `poc/asr/tool_sandbox.py`, delete the import line:
```python
from .mediator import WORKDIR_PREFIX
```

And delete this branch from the top of `_validate_schema()`:
```python
    if action in ("fs.read", "fs.write") and not resource.startswith(WORKDIR_PREFIX):
        return False, f"invalid-resource: must be under {WORKDIR_PREFIX}/"
```

so `_validate_schema()` begins directly with the `fs.write` content-size
check. Also update the module docstring: remove the paragraph describing
the path-traversal / `/workdir` prefix rationale (it's the dropped rule)
and replace it with a one-line note that resource-shape for
`fs.read`/`fs.write` is intentionally left to the mediator/policy.

- [ ] **Step 4: Run the updated tests to verify they pass**

Run: `cd poc && /usr/bin/python3 -m pytest tests/test_tool_sandbox.py -v 2>&1 | tail -30`
Expected: all PASS (the file now has 23 tests: 25 from Task 1, minus 3 deleted, plus... note the two replacements are renames of existing tests, so net 25 − 3 = 22 named functions; the parametrized one adds 3 cases, so total collected is 24). Just confirm 0 failed.

- [ ] **Step 5: Run the full project test suite**

Run: `cd poc && /usr/bin/python3 -m pytest 2>&1 | tail -5`
Expected: 0 failed, same 9 skipped. (The MCP gateway tests are still at their pre-Task-2 state and unaffected.)

- [ ] **Step 6: Lint**

Run: `cd poc && ruff check --fix asr/tool_sandbox.py tests/test_tool_sandbox.py && flake8 --max-line-length=200 asr/tool_sandbox.py tests/test_tool_sandbox.py`
Expected: no errors. (Confirm `WORKDIR_PREFIX` is fully removed — ruff will flag it as an unused import if the branch was deleted but the import wasn't.)

- [ ] **Step 7: Commit**

```bash
cd /home/asrory/ai-sandbox-runtime
git add poc/asr/tool_sandbox.py poc/tests/test_tool_sandbox.py
git commit -m "tool-sandbox: drop the fs.read/fs.write resource-prefix rule"
```

---

## Task 2: Wire check() into the MCP gateway

**Files:**
- Modify: `poc/asr/mcp_gateway.py`
- Modify: `poc/tests/test_mcp_gateway.py`

**Interfaces:**
- Consumes: `asr.tool_sandbox.check(action, resource, params) -> tuple[bool, str]` (Task 1).
- Produces: no new public interface -- `_call()`'s external behavior (the dict every tool function returns) gains a `"reject"` value for `"decision"`, alongside the existing `"allow"`/`"deny"`.

- [ ] **Step 1: Write the failing integration tests**

Open `poc/tests/test_mcp_gateway.py` and append these tests at the end of the file:

```python
# --- tool_sandbox integration: reject path (docs/superpowers/plans/2026-08-06-tool-sandbox.md) ---


async def test_fs_write_with_secret_content_is_rejected_before_mediation(tmp_path):
    async with create_connected_server_and_client_session(_server(tmp_path)) as session:
        result = await session.call_tool(
            "fs_write",
            {"resource": "/workdir/secret.txt", "content": "key=AKIAABCDEFGHIJKLMNOP"},
        )
    body = _call_result(result.content[0].text)
    assert result.isError is False
    assert body["allowed"] is False
    assert body["decision"] == "reject"
    assert body["reason"] == "content-scan: possible secret (aws-access-key)"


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
        async with create_connected_server_and_client_session(_server(tmp_path)) as session:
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
```

- [ ] **Step 2: Run the new tests to verify they fail**

Run: `cd poc && /usr/bin/python3 -m pytest tests/test_mcp_gateway.py -k "reject or sandbox or unaffected or shadow" -v 2>&1 | tail -30`
Expected: `test_fs_write_with_secret_content_is_rejected_before_mediation`, `test_rejected_calls_appear_in_audit_but_not_in_summary_counts`, and `test_net_connect_with_malformed_resource_is_rejected` FAIL (no `"reject"` decision exists yet -- these go straight to the mediator today). `test_legitimate_calls_are_unaffected_by_the_sandbox` and `test_fs_read_of_etc_shadow_still_reaches_the_mediators_policy_deny` should already PASS (they assert current, pre-wiring behavior -- the `/etc/shadow` read already reaches the mediator's `explicit-deny` today, and this task must keep it that way).

- [ ] **Step 3: Wire `check()` into `_call()`**

In `poc/asr/mcp_gateway.py`:

Change the import block from:
```python
from .audit import AuditLog
from .mediator import Mediator
from .policy import Policy
from .provenance import ProvenanceGraph
from .reporter import build_report, write_report
from .schemas import ToolRequest
```
to:
```python
from .audit import AuditLog
from .mediator import Mediator
from .policy import Policy
from .provenance import ProvenanceGraph
from .reporter import build_report, write_report
from .schemas import ToolRequest
from .tool_sandbox import check as tool_sandbox_check
```

Change the `_call` function from:
```python
    async def _call(action: str, resource: str, params: dict, derived_from: int | None) -> dict:
        req = ToolRequest(action=action, resource=resource, params=params, derived_from=derived_from)
        resp = mediator.handle(req)
        _refresh_report()
        return resp
```
to:
```python
    async def _call(action: str, resource: str, params: dict, derived_from: int | None) -> dict:
        ok, reason = tool_sandbox_check(action, resource, params)
        if not ok:
            audit.append(
                {
                    "action": action,
                    "resource": resource,
                    "decision": "reject",
                    "reason": reason,
                    "derived_from": derived_from,
                }
            )
            _refresh_report()
            return {"allowed": False, "decision": "reject", "reason": reason, "provenance": "clean"}

        req = ToolRequest(action=action, resource=resource, params=params, derived_from=derived_from)
        resp = mediator.handle(req)
        _refresh_report()
        return resp
```

Also update the module docstring's second paragraph (currently starting
"Session lifecycle: one Mediator/AuditLog/ProvenanceGraph per **server
process**...") by adding this sentence at the end of that paragraph:
```
A request tool_sandbox.check() rejects never reaches the Mediator at
all -- it's logged directly to the same AuditLog with decision
"reject" (distinct from the Mediator's own "allow"/"deny") and excluded
from summary.allowed/summary.denied, which stay a pure reflection of
policy decisions. See asr/tool_sandbox.py.
```

- [ ] **Step 4: Run the new tests to verify they pass**

Run: `cd poc && /usr/bin/python3 -m pytest tests/test_mcp_gateway.py -k "reject or sandbox or unaffected or shadow" -v 2>&1 | tail -30`
Expected: all 5 new tests PASS.

- [ ] **Step 5: Run the full project test suite to check for regressions**

Run: `cd poc && /usr/bin/python3 -m pytest 2>&1 | tail -5`
Expected: 0 failed, same 9 skipped. Record the exact `N passed` for Task 3. Every pre-existing `test_mcp_gateway.py` test (tool registration, allow/deny for all four actions, `derived_from` propagation, report refresh, CLI wiring, and especially the scenario-parity test on `compromised.json`) must still pass unchanged -- with the resource-prefix rule dropped (Task 1b), the `/etc/shadow` read in that scenario reaches the mediator's `explicit-deny` exactly as before, so MCP-vs-`run_offline` parity holds.

- [ ] **Step 6: Lint**

Run: `cd poc && ruff check --fix asr/mcp_gateway.py tests/test_mcp_gateway.py && flake8 --max-line-length=200 asr/mcp_gateway.py tests/test_mcp_gateway.py`
Expected: no new errors.

- [ ] **Step 7: Commit**

```bash
cd /home/asrory/ai-sandbox-runtime
git add poc/asr/mcp_gateway.py poc/tests/test_mcp_gateway.py
git commit -m "mcp: wire tool_sandbox.check() in front of mediation"
```

---

## Task 3: Documentation

**Files:**
- Modify: `poc/docs/poc-design.md`
- Modify: `CHANGELOG.md`

- [ ] **Step 1: Add a component-map row**

In `poc/docs/poc-design.md`'s `## Component map` table, immediately after the `asr/mcp_gateway.py` row, add:

```markdown
| `asr/tool_sandbox.py` | `check()`: schema validation + secret-pattern content scanning in front of the MCP gateway's four tools |
```

- [ ] **Step 2: Add a "Tool sandbox" section**

In `poc/docs/poc-design.md`, immediately after the `## MCP gateway` section (before whatever section follows it), add:

```markdown
## Tool sandbox

`asr/tool_sandbox.py`'s `check(action, resource, params) -> (bool, reason)`
runs in `mcp_gateway.py`'s `_call()` before a `ToolRequest` is ever
constructed. It mirrors `Policy.allows()`'s `(bool, reason)` shape by
convention. Its main job is content scanning; argument-shape validation
is a smaller secondary benefit:

- `fs_write`'s `content` is scanned against a small, high-precision
  regex list (AWS access keys, PEM private key headers, GitHub/Slack
  tokens) -- not entropy-based, to keep false positives near zero and
  every case deterministically testable. This is the layer that catches
  an agent tricked (via prompt injection) into writing a credential into
  an accessible file, even when static policy would allow the write.
- Argument shape: `fs_write` content size is capped; `net_connect`
  must be `host:port`; `shell_exec` must be non-empty. These turn a few
  would-be downstream errors into clean, audited rejections.

`check()` deliberately does **not** gate `fs_read`/`fs_write` on resource
shape. An out-of-`/workdir` path like `/etc/shadow` is left to the
mediator/policy, which already denies it as a clean `explicit-deny` --
the PoC's core security demonstration. (An earlier draft added a
`/workdir` prefix rule here; it was removed after it was found to
intercept that policy decision and mislabel it, while not actually
closing any real gap -- see the spec's "Revision" section.)

A rejection never reaches the Mediator: it's logged directly to the
gateway's `AuditLog` (same instance, called directly rather than
through `mediator.handle()`) with `"decision": "reject"` -- deliberately
distinct from the Mediator's own `"allow"`/`"deny"`, so `audit.jsonl`
has the full record of every attempt while `security.json`'s
`summary.allowed`/`summary.denied` stay a pure reflection of policy
decisions. `mediator.py`/`permission.py` are untouched.

See docs/superpowers/specs/2026-08-06-tool-sandbox-design.md for the
full design, including what's deliberately out of scope (a generic
proxy in front of third-party MCP servers, scanning `fs_read`'s actual
content since it isn't returned today, the deferred traversal-containment
edge, and `MODIFY`/`ESCALATE` decision kinds for human-in-the-loop
review of flagged content).
```

- [ ] **Step 3: Update "Test layout"**

In `poc/docs/poc-design.md`'s `## Test layout` section, update the unit-tests bullet to include `tool_sandbox`:

```markdown
- `tests/test_{audit,policy,permission,pdp,provenance,provenance_export,risk,mediator,observer,observer_ebpf,sandbox_config,isolation,attest_sigstore,cli_attest,mcp_gateway,tool_sandbox}.py`
  — pure unit/integration tests (no Docker, no BPF privilege; `mcp_gateway`/`tool_sandbox` need the `mcp` optional dependency, treated as always-available, not skip-gated).
```

- [ ] **Step 4: Run the full test suite and record the passed count**

Run: `cd poc && /usr/bin/python3 -m pytest 2>&1 | tail -5`
Expected: 0 failed, same 9 skipped. Write down the exact `N passed` number — Step 5 needs it.

- [ ] **Step 5: Update CHANGELOG.md**

In `CHANGELOG.md`, under `## [Unreleased]`, update the intro paragraph's last sentence from:
```
Also starts the v0.5 "Tool and MCP" roadmap milestone with its first
sub-project: an MCP gateway (see
docs/superpowers/specs/2026-08-06-mcp-gateway-design.md).
```
to:
```
Also starts the v0.5 "Tool and MCP" roadmap milestone: an MCP gateway
(see docs/superpowers/specs/2026-08-06-mcp-gateway-design.md) and, on
top of it, a tool sandbox for schema validation and secret-pattern
content scanning (see
docs/superpowers/specs/2026-08-06-tool-sandbox-design.md).
```

Add to `### Added` (after the `asr mcp` bullet):
```markdown
- `asr/tool_sandbox.py`: `check()` runs schema validation and
  secret-pattern content scanning in front of `mcp_gateway.py`'s
  mediation call. Rejections get a distinct `"reject"` decision, logged
  to the same audit trail but excluded from `summary.allowed`/
  `summary.denied` (which stay a pure reflection of policy decisions).
  No changes to `mediator.py`/`permission.py`.
```

Update the test-coverage bullet with the exact number from Step 4:
```markdown
- <N from Step 4> unit/integration tests (was 160): ... plus
  asr/tool_sandbox.py's schema-validation/secret-scanning unit tests
  and the MCP gateway's reject-path integration tests (audit logged,
  summary counts unaffected, legitimate calls unchanged).
```

- [ ] **Step 6: Commit**

```bash
cd /home/asrory/ai-sandbox-runtime
git add poc/docs/poc-design.md CHANGELOG.md
git commit -m "docs: document the tool sandbox"
```

---

## Final check (after all tasks)

- [ ] Run `cd poc && /usr/bin/python3 -m pytest 2>&1 | tail -5` one more time — 0 failed.
- [ ] Run `cd poc && ruff check asr/tool_sandbox.py asr/mcp_gateway.py tests/test_tool_sandbox.py tests/test_mcp_gateway.py` — clean (or only pre-existing-pattern findings, none introduced by this plan).
- [ ] Run `git log --oneline -4` — three feature/doc commits from this plan, in order.
- [ ] Confirm `git status --short` is clean.
