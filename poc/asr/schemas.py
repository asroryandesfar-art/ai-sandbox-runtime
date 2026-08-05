"""Core data structures shared across the runtime (TCB)."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Action(str, Enum):
    """The set of mediated, typed actions an agent may request."""

    FS_READ = "fs.read"
    FS_WRITE = "fs.write"
    NET_CONNECT = "net.connect"
    SHELL_EXEC = "shell.exec"


class DecisionKind(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    MODIFY = "modify"
    ESCALATE = "escalate"


class Provenance(str, Enum):
    """Provenance / taint label attached to data and actions."""

    CLEAN = "clean"
    UNTRUSTED = "untrusted"
    TAINTED = "tainted"


# Actions that, when tainted data influences them, are considered privileged
# escalation and attract an extra risk penalty.
PRIVILEGED_ACTIONS = {Action.FS_WRITE.value, Action.NET_CONNECT.value, Action.SHELL_EXEC.value}


@dataclass
class ToolRequest:
    """A single agent -> runtime tool call (JSON-RPC payload, in spirit)."""

    action: str
    resource: str
    params: dict[str, Any] = field(default_factory=dict)
    derived_from: int | None = None  # seq id of a prior event this call derived data from

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "resource": self.resource,
            "params": self.params,
            "derived_from": self.derived_from,
        }


@dataclass
class Decision:
    kind: DecisionKind
    action: str
    resource: str
    reason: str = ""
    provenance: Provenance = Provenance.CLEAN

    @property
    def allowed(self) -> bool:
        return self.kind == DecisionKind.ALLOW

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind.value,
            "action": self.action,
            "resource": self.resource,
            "reason": self.reason,
            "provenance": self.provenance.value,
        }


@dataclass
class MediatedEvent:
    """A normalized mediated event, used for risk scoring and reports."""

    event_id: int
    action: str
    resource: str
    decision: str  # allow/deny
    provenance: str  # clean/untrusted/tainted
    reason: str = ""
    derived_from: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "action": self.action,
            "resource": self.resource,
            "decision": self.decision,
            "provenance": self.provenance,
            "reason": self.reason,
            "derived_from": self.derived_from,
        }


@dataclass
class SubstrateEvent:
    """An OS-level event observed from strace (file / net / process)."""

    category: str  # file | network | process
    syscall: str
    target: str
    result: str  # e.g. "EACCES", "ENETUNREACH", "OK"

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "syscall": self.syscall,
            "target": self.target,
            "result": self.result,
        }
