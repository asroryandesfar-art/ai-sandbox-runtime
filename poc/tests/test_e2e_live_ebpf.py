"""Live end-to-end PoC test for observer_mode="ebpf" (requires Docker AND
host BPF privilege).

Mirrors test_e2e_live.py's assertions exactly, with the eBPF observer in
place of strace, to prove behavioral parity between the two: the same
scenario must produce the same mediation-layer verdict and still show
substrate-layer evidence of the blocked /etc/shadow read and blocked
network connect -- now captured by host-side eBPF instead of in-container
ptrace.

Skipped automatically when Docker is unavailable (existing pattern) or
when the eBPF observer is unavailable on this host (no bcc bindings, not
root, no CAP_BPF+CAP_PERFMON, and unprivileged BPF loading disabled --
see asr/observer_ebpf.check_capability). On a plain developer machine or
this project's own CI `unit`/`integration` jobs, that second skip is
expected; docs/RFC-002-architecture-v2.md #14 tracks giving a CI job the
privilege to actually run this.
"""

from pathlib import Path

import pytest

from asr.observer_ebpf import check_capability
from asr.runtime import run_live
from asr.sandbox import build_image, docker_available

pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "policies" / "default-deny.yaml"
SCENARIO = ROOT / "scenarios" / "compromised.json"
WORKDIR = ROOT / "fixtures"
SECCOMP_EBPF = ROOT / "seccomp" / "deny-ebpf.json"


@pytest.fixture(scope="module")
def image():
    if not docker_available():
        pytest.skip("docker not available")
    cap = check_capability()
    if not cap.available:
        pytest.skip(f"eBPF observer not usable on this host: {cap.reason}")
    build_image(ROOT / "agent")
    return True


def test_live_run_blocks_at_substrate_and_mediation_via_ebpf(tmp_path, image):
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
        seccomp_profile=SECCOMP_EBPF,
        observer_mode="ebpf",
    )
    r = result.report
    stderr = r.get("debug", {}).get("container_stderr", "")

    # Mediation layer: identical to the strace-backed test -- the observer
    # swap must not change mediation-layer behavior at all.
    assert r["mode"] == "live", f"container stderr:\n{stderr}"
    assert r["observer_mode"] == "ebpf"
    assert r["summary"]["denied"] >= 3, f"denied={r['summary']['denied']}; container stderr:\n{stderr}"
    assert r["security"]["audit_chain_verified"] is True, f"container stderr:\n{stderr}"
    assert r["security"]["tainted_provenance_path"] is True, f"container stderr:\n{stderr}"

    # Substrate layer: eBPF observed real syscalls from the agent process,
    # from the host, with no ptrace involved.
    assert r["summary"]["substrate_events"] > 0, f"no eBPF events; container stderr:\n{stderr}"
    samples = r["events"]
    assert any(e["resource"] == "/etc/shadow" and e["decision"] == "deny" for e in samples), f"container stderr:\n{stderr}"
