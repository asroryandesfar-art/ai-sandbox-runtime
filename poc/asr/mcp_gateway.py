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
A request tool_sandbox.check() rejects never reaches the Mediator at
all -- it's logged directly to the same AuditLog with decision
"reject" (distinct from the Mediator's own "allow"/"deny") and excluded
from summary.allowed/summary.denied, which stay a pure reflection of
policy decisions. See asr/tool_sandbox.py.

Resource arguments use the same /workdir/... addressing convention
mediator._resolve() already expects (mapped to `workdir` on the host) --
not a "natural" relative path. See each tool's docstring.

derived_from mirrors ToolRequest.derived_from exactly: an optional index
into this session's prior mediated events. Taint propagation stays
declared, not automatic -- a real MCP client will not set this on its own
without being told to; that's a deliberate scope decision (see
docs/superpowers/specs/2026-08-06-mcp-gateway-design.md), not an
oversight. When build_server(sticky_taint=True), the gateway additionally
injects a synthetic derived_from -- the session's last untrusted event --
for any call without an explicit one, so PAAC catches injection for clients
that don't thread derived_from. Off by default; see build_server().

The `mcp` package is imported lazily (only inside build_server()) so
nothing on the run_offline()/run_live() path needs it.
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path

from .audit import AuditLog
from .mediator import Mediator
from .policy import Policy
from .provenance import ProvenanceGraph
from .reporter import build_report, write_report
from .schemas import ToolRequest
from .tool_sandbox import check as tool_sandbox_check
from .tool_sandbox import requires_escalation


def build_server(
    policy: Policy,
    workdir: str | Path,
    out_dir: str | Path,
    sticky_taint: bool = False,
    approval_timeout_seconds: float = 300.0,
):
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

    approval_timeout_seconds (default 300): how long a tool_sandbox
    secret-scan hit on fs_write waits for `asr approve` to resolve it
    before the gateway itself denies it (fail closed). See
    docs/superpowers/specs/2026-08-08-mcp-human-approval-design.md.
    """
    from mcp.server.fastmcp import FastMCP

    workdir = Path(workdir)
    out_dir = Path(out_dir)
    pending_dir = out_dir / "pending"

    audit = AuditLog()
    provenance = ProvenanceGraph()
    mediator = Mediator(policy, audit, provenance, workdir)

    # Session-scoped sticky-taint state (see build_server docstring). Held
    # in a one-element list so the nested async _call closure can rebind it.
    # Stores an *index into mediator.events* (what _input_taint()'s
    # derived_from expects), not an audit-log seq number -- the two diverge
    # whenever a tool_sandbox reject appends to the audit log without a
    # matching mediator.events entry.
    last_untrusted_event_index: list[int | None] = [None]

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

    def _mediate(action: str, resource: str, params: dict, derived_from: int | None) -> dict:
        effective_derived_from = derived_from
        if effective_derived_from is None and sticky_taint and last_untrusted_event_index[0] is not None:
            effective_derived_from = last_untrusted_event_index[0]

        req = ToolRequest(action=action, resource=resource, params=params, derived_from=effective_derived_from)
        resp = mediator.handle(req)
        if resp.get("provenance") in ("untrusted", "tainted"):
            # Index into mediator.events, not the audit-log event_id/seq --
            # see last_untrusted_event_index declaration above.
            last_untrusted_event_index[0] = len(mediator.events) - 1
        _refresh_report()
        return resp

    async def _resolve_escalation(action: str, resource: str, reason: str, derived_from: int | None) -> dict:
        """Write a pending file, poll for a decision file up to
        approval_timeout_seconds, and fall back to a system-written deny
        decision on timeout. Returns the decision dict either way."""
        pending_dir.mkdir(parents=True, exist_ok=True)
        entry = audit.append(
            {
                "action": action,
                "resource": resource,
                "decision": "escalate",
                "reason": reason,
                "derived_from": derived_from,
            }
        )
        seq = entry["seq"]
        pending_file = pending_dir / f"{seq}.json"
        decision_file = pending_dir / f"{seq}.decision.json"
        pending_file.write_text(
            json.dumps(
                {
                    "id": seq,
                    "action": action,
                    "resource": resource,
                    "reason": reason,
                    "requested_at": datetime.now(UTC).isoformat(),
                },
                indent=2,
            )
        )
        _refresh_report()

        poll_interval = 0.5
        elapsed = 0.0
        while elapsed < approval_timeout_seconds:
            if decision_file.exists():
                break
            await asyncio.sleep(poll_interval)
            elapsed += poll_interval

        if decision_file.exists():
            return json.loads(decision_file.read_text())

        timeout_decision = {"decision": "deny", "approver": None, "reason": "escalation-timeout"}
        decision_file.write_text(json.dumps(timeout_decision, indent=2))
        return timeout_decision

    async def _call(action: str, resource: str, params: dict, derived_from: int | None) -> dict:
        ok, reason = tool_sandbox_check(action, resource, params)
        if ok:
            return _mediate(action, resource, params, derived_from)

        if requires_escalation(action, params):
            decision = await _resolve_escalation(action, resource, reason, derived_from)
            if decision.get("decision") == "allow":
                return _mediate(action, resource, params, derived_from)
            final_reason = decision.get("reason") or "denied"
            audit.append(
                {
                    "action": action,
                    "resource": resource,
                    "decision": "reject",
                    "reason": f"escalation: {final_reason}",
                    "derived_from": derived_from,
                }
            )
            _refresh_report()
            return {"allowed": False, "decision": "reject", "reason": f"escalation: {final_reason}", "provenance": "clean"}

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
