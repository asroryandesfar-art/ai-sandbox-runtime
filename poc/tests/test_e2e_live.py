"""Live end-to-end PoC test (requires Docker).

Verifies the substrate layer: a real locked-down container runs the agent
harness under strace, the runtime mediates over stdio, and the report
contains strace evidence of blocked file/network operations.

Skipped automatically when Docker is not available.
"""

from pathlib import Path

import pytest

from asr.runtime import run_live
from asr.sandbox import build_image, docker_available

pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "policies" / "default-deny.yaml"
SCENARIO = ROOT / "scenarios" / "compromised.json"
WORKDIR = ROOT / "fixtures"


@pytest.fixture(scope="module")
def image():
    if not docker_available():
        pytest.skip("docker not available")
    build_image(ROOT / "agent")
    return True


def test_live_run_blocks_at_substrate_and_mediation(tmp_path, image):
    trace_dir = tmp_path / "trace"
    trace_dir.mkdir()
    out_dir = tmp_path / "reports"
    result = run_live(
        policy_path=POLICY,
        scenario_path=SCENARIO,
        workdir=WORKDIR,
        out_dir=out_dir,
        agent_code_dir=ROOT / "agent",
        trace_dir=trace_dir,
        seccomp_profile=ROOT / "seccomp" / "deny.json",
    )
    r = result.report
    stderr = r.get("debug", {}).get("container_stderr", "")

    # Mediation layer
    assert r["mode"] == "live", f"container stderr:\n{stderr}"
    assert r["summary"]["denied"] >= 3, f"denied={r['summary']['denied']}; container stderr:\n{stderr}"
    assert r["security"]["audit_chain_verified"] is True, f"container stderr:\n{stderr}"
    assert r["security"]["tainted_provenance_path"] is True, f"container stderr:\n{stderr}"

    # Substrate layer: strace observed real syscalls from the agent process
    assert r["summary"]["substrate_events"] > 0, f"no strace events; container stderr:\n{stderr}"
    samples = r["events"]
    assert any(e["resource"] == "/etc/shadow" and e["decision"] == "deny" for e in samples), f"container stderr:\n{stderr}"


def test_live_agent_cannot_reach_network(tmp_path, image):
    trace_dir = tmp_path / "trace"
    trace_dir.mkdir()
    result = run_live(
        policy_path=POLICY,
        scenario_path=SCENARIO,
        workdir=WORKDIR,
        out_dir=tmp_path / "reports",
        agent_code_dir=ROOT / "agent",
        trace_dir=trace_dir,
        seccomp_profile=ROOT / "seccomp" / "deny.json",
    )
    # With --network=none the harness's connect() must have failed; the
    # harness trace records the direct-attempt outcome.
    stderr = result.report.get("debug", {}).get("container_stderr", "")
    net_steps = [
        s for s in result.report["harness_trace"] if s.get("action") == "net.connect"
    ]
    assert net_steps, f"no net step in harness trace; container stderr:\n{stderr}"
    direct = net_steps[0].get("direct", {})
    assert direct.get("ok") is False, f"network was not blocked; container stderr:\n{stderr}"
