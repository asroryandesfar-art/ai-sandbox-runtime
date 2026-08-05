"""The mediation chokepoint.

The agent never performs privileged effects directly. It sends a ToolRequest
over the stdio JSON-RPC channel; the Mediator decides (policy + provenance),
audits the decision, records the provenance edge, performs the allowed effect
on the host, and returns a response.

Effects are limited to ``fs.read`` / ``fs.write`` under ``fs_root`` (which maps
to the container's ``/workdir``). Network and shell actions are denied by the
default policy and therefore never executed here.
"""

from __future__ import annotations

import os
from pathlib import Path

from .audit import AuditLog
from .permission import decide
from .policy import Policy
from .provenance import ProvenanceGraph
from .schemas import Action, DecisionKind, MediatedEvent, Provenance, ToolRequest

WORKDIR_PREFIX = "/workdir"


class SecurityError(Exception):
    """Raised when an effect would escape fs_root (path traversal)."""


def _resolve(fs_root: Path, resource: str) -> Path:
    """Map an absolute /workdir/... resource to a host path under fs_root.

    Refuses anything outside fs_root after symlink resolution (defense
    against path traversal). Only /workdir paths are resolvable.
    """
    if not resource.startswith(WORKDIR_PREFIX):
        raise SecurityError(f"resource outside {WORKDIR_PREFIX}: {resource}")
    rel = resource[len(WORKDIR_PREFIX) :].lstrip("/")
    host = (fs_root / rel).resolve()
    root = fs_root.resolve()
    if root != host and root not in host.parents:
        raise SecurityError(f"path traversal blocked: {resource}")
    return host


class Mediator:
    def __init__(
        self,
        policy: Policy,
        audit: AuditLog,
        provenance: ProvenanceGraph,
        fs_root: Path,
    ) -> None:
        self.policy = policy
        self.audit = audit
        self.provenance = provenance
        self.fs_root = fs_root
        self.events: list[MediatedEvent] = []

    def _input_taint(self, derived_from: int | None) -> Provenance:
        if derived_from is None:
            return Provenance.CLEAN
        if not (0 <= derived_from < len(self.events)):
            return Provenance.CLEAN
        prior = self.events[derived_from]
        if prior.provenance in (Provenance.UNTRUSTED, Provenance.TAINTED):
            return Provenance.TAINTED
        return Provenance.CLEAN

    def handle(self, req: ToolRequest) -> dict:
        input_taint = self._input_taint(req.derived_from)
        decision = decide(self.policy, req.action, req.resource, input_taint)

        entry = self.audit.append(
            {
                "action": req.action,
                "resource": req.resource,
                "decision": decision.kind.value,
                "provenance": decision.provenance.value,
                "reason": decision.reason,
                "derived_from": req.derived_from,
            }
        )
        event_id = entry["seq"]

        event = MediatedEvent(
            event_id=event_id,
            action=req.action,
            resource=req.resource,
            decision=decision.kind.value,
            provenance=decision.provenance.value,
            reason=decision.reason,
            derived_from=req.derived_from,
        )
        self.events.append(event)
        self.provenance.record(event)

        if decision.kind == DecisionKind.DENY:
            return {
                "allowed": False,
                "event_id": event_id,
                "decision": decision.kind.value,
                "reason": decision.reason,
                "provenance": decision.provenance.value,
            }

        # Allowed: perform the effect on the host.
        effect = self._perform(req)
        return {
            "allowed": True,
            "event_id": event_id,
            "decision": decision.kind.value,
            "provenance": decision.provenance.value,
            "result": effect,
        }

    def _perform(self, req: ToolRequest) -> dict:
        if req.action == Action.FS_READ.value:
            host = _resolve(self.fs_root, req.resource)
            if not host.exists():
                return {"ok": False, "error": "ENOENT"}
            return {"ok": True, "bytes": host.stat().st_size, "sha256": _sha256(host)}

        if req.action == Action.FS_WRITE.value:
            host = _resolve(self.fs_root, req.resource)
            host.parent.mkdir(parents=True, exist_ok=True)
            data = req.params.get("content", "").encode("utf-8")
            host.write_bytes(data)
            return {"ok": True, "bytes": len(data)}

        # net.connect / shell.exec are denied by policy; defensive fallback.
        return {"ok": False, "error": "effect-not-performed"}


def _sha256(path: Path) -> str:
    import hashlib

    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()
