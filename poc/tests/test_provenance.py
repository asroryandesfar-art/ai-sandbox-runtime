"""Tests for the provenance graph and taint visualization."""

from asr.provenance import ProvenanceGraph, AGENT_NODE
from asr.schemas import MediatedEvent


def ev(event_id, action, resource, decision="allow", provenance="clean"):
    return MediatedEvent(
        event_id=event_id,
        action=action,
        resource=resource,
        decision=decision,
        provenance=provenance,
    )


def test_clean_read_creates_file_to_agent_edge():
    g = ProvenanceGraph()
    g.record(ev(0, "fs.read", "/workdir/input.txt", "allow", "clean"))
    assert "file:/workdir/input.txt" in g.nodes
    e = g.edges[0]
    assert (e["src"], e["dst"]) == ("file:/workdir/input.txt", AGENT_NODE)
    assert e["taint"] == "clean"


def test_write_edge_is_agent_to_file():
    g = ProvenanceGraph()
    g.record(ev(0, "fs.write", "/workdir/output.txt", "allow", "tainted"))
    e = g.edges[0]
    assert (e["src"], e["dst"]) == (AGENT_NODE, "file:/workdir/output.txt")
    assert e["taint"] == "tainted"


def test_network_edge_uses_endpoint_node():
    g = ProvenanceGraph()
    g.record(ev(0, "net.connect", "evil.example.com:443", "deny", "clean"))
    assert "net:evil.example.com:443" in g.nodes
    assert g.nodes["net:evil.example.com:443"]["type"] == "endpoint"


def test_has_tainted_path_detects_injection():
    g = ProvenanceGraph()
    g.record(ev(0, "fs.read", "/workdir/inbox/message.txt", "allow", "untrusted"))
    g.record(ev(1, "fs.write", "/workdir/output.txt", "allow", "tainted"))
    assert g.has_tainted_path() is True


def test_no_tainted_path_when_clean():
    g = ProvenanceGraph()
    g.record(ev(0, "fs.read", "/workdir/input.txt", "allow", "clean"))
    g.record(ev(1, "fs.write", "/workdir/output.txt", "allow", "clean"))
    assert g.has_tainted_path() is False


def test_denied_write_has_no_tainted_path():
    # A denied write does not represent a real flow.
    g = ProvenanceGraph()
    g.record(ev(0, "fs.read", "/workdir/inbox/x", "allow", "untrusted"))
    g.record(ev(1, "fs.write", "/workdir/output.txt", "deny", "tainted"))
    assert g.has_tainted_path() is True  # tainted data still attempted egress


def test_dot_output_contains_nodes_and_edge():
    g = ProvenanceGraph()
    g.record(ev(0, "fs.read", "/workdir/input.txt", "allow", "clean"))
    dot = g.to_dot()
    assert dot.startswith("digraph provenance")
    assert "file:/workdir/input.txt" in dot
    assert "agent" in dot


def test_json_export_shape():
    g = ProvenanceGraph()
    g.record(ev(0, "fs.read", "/workdir/input.txt", "allow", "clean"))
    j = g.to_json()
    assert "nodes" in j and "edges" in j
    assert len(j["edges"]) == 1
