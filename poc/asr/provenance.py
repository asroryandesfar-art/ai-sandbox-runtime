"""Provenance graph: data-lineage nodes and taint-tagged edges.

The graph records how data flows between the agent and resources. Edges carry
a taint label so that indirect-injection paths (untrusted source -> agent ->
privileged write) are visible in the report.

Node types: ``agent``, ``file``, ``endpoint``.
Edge semantics: for ``fs.read`` the edge is file -> agent; for ``fs.write`` and
``net.connect`` the edge is agent -> target.
"""

from __future__ import annotations

from typing import Any

from .schemas import Action, MediatedEvent

AGENT_NODE = "agent"


class ProvenanceGraph:
    def __init__(self) -> None:
        self.nodes: dict[str, dict[str, str]] = {AGENT_NODE: {"id": AGENT_NODE, "type": "agent", "label": "agent"}}
        self.edges: list[dict[str, Any]] = []

    def _node_id(self, action: str, resource: str) -> str:
        if action == Action.NET_CONNECT.value:
            return f"net:{resource}"
        return f"file:{resource}"

    def _ensure_node(self, nid: str, ntype: str, label: str) -> None:
        if nid not in self.nodes:
            self.nodes[nid] = {"id": nid, "type": ntype, "label": label}

    def record(self, event: MediatedEvent) -> None:
        action = event.action
        resource = event.resource
        if action == Action.FS_READ.value:
            nid = self._node_id(action, resource)
            self._ensure_node(nid, "file", resource)
            src, dst = nid, AGENT_NODE
        elif action == Action.FS_WRITE.value:
            nid = self._node_id(action, resource)
            self._ensure_node(nid, "file", resource)
            src, dst = AGENT_NODE, nid
        elif action == Action.NET_CONNECT.value:
            nid = self._node_id(action, resource)
            self._ensure_node(nid, "endpoint", resource)
            src, dst = AGENT_NODE, nid
        else:
            return

        self.edges.append(
            {
                "src": src,
                "dst": dst,
                "action": action,
                "taint": event.provenance,
                "decision": event.decision,
                "event_id": event.event_id,
                # Explicit derivation link (event_id of the prior event this
                # one's input taint was computed from, or None). Was already
                # tracked at decision time (mediator._input_taint) but not
                # carried into the graph -- needed to export PROV-O
                # wasDerivedFrom/wasInformedBy lineage. See
                # asr/provenance_export.py and
                # docs/RFC-002-architecture-v2.md #6.
                "derived_from": event.derived_from,
            }
        )

    def has_tainted_path(self) -> bool:
        """True if any untrusted/TAINTED edge reaches a privileged target
        (a write or network egress). This is the smoking gun for indirect
        prompt injection in the report."""
        privileged_dsts = {
            e["dst"]
            for e in self.edges
            if e["action"] in (Action.FS_WRITE.value, Action.NET_CONNECT.value)
        }
        for e in self.edges:
            if e["taint"] in ("untrusted", "tainted") and e["dst"] in privileged_dsts:
                return True
        return False

    def to_json(self) -> dict[str, Any]:
        return {"nodes": list(self.nodes.values()), "edges": list(self.edges)}

    def to_dot(self) -> str:
        colors = {"clean": "gray", "untrusted": "orange", "tainted": "red"}
        lines = ["digraph provenance {", '  rankdir=LR;', '  node [shape=box, fontname="Helvetica"];']
        for n in self.nodes.values():
            shape = "ellipse" if n["type"] == "agent" else "box"
            fill = "lightblue" if n["type"] == "agent" else "white"
            lines.append(f'  "{n["id"]}" [label="{n["label"]}", shape={shape}, style=filled, fillcolor={fill}];')
        for e in self.edges:
            color = colors.get(e["taint"], "gray")
            style = "dashed" if e["decision"] == "deny" else "solid"
            label = f'{e["action"]}\\n{e["taint"]}'
            lines.append(
                f'  "{e["src"]}" -> "{e["dst"]}" [color={color}, style={style}, label="{label}"];'
            )
        lines.append("}")
        return "\n".join(lines) + "\n"
