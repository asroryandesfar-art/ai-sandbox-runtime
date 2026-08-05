"""Tests for the IsolationBackend protocol and its Docker implementation.

No Docker daemon required: constructing a Sandbox/SandboxConfig doesn't
touch the filesystem or subprocess (see test_sandbox_config.py for the
same principle applied to command construction).
"""

from pathlib import Path

from asr.isolation import IsolationBackend
from asr.sandbox import DockerBackend, Sandbox, SandboxConfig

ROOT = Path(__file__).resolve().parent.parent


def _sandbox() -> Sandbox:
    cfg = SandboxConfig(
        agent_code_dir=ROOT / "agent",
        workdir=ROOT / "fixtures",
        trace_dir=Path("/tmp/asr-trace"),
        scenario_path=ROOT / "scenarios" / "clean.json",
        seccomp_profile=ROOT / "seccomp" / "deny.json",
    )
    return Sandbox(cfg)


def test_docker_backend_is_sandbox():
    # DockerBackend is the IsolationBackend-facing name for this module's
    # implementation -- not a separate class to keep in sync.
    assert DockerBackend is Sandbox


def test_sandbox_satisfies_isolation_backend_protocol():
    assert isinstance(_sandbox(), IsolationBackend)


def test_docker_backend_satisfies_isolation_backend_protocol():
    cfg = SandboxConfig(
        agent_code_dir=ROOT / "agent",
        workdir=ROOT / "fixtures",
        trace_dir=Path("/tmp/asr-trace"),
        scenario_path=ROOT / "scenarios" / "clean.json",
        seccomp_profile=ROOT / "seccomp" / "deny.json",
    )
    assert isinstance(DockerBackend(cfg), IsolationBackend)


def test_isolation_backend_protocol_shape():
    # runtime_checkable Protocols only check attribute presence, not
    # signatures -- pin the three methods runtime.py actually calls so a
    # future edit to the interface can't silently drop one.
    assert hasattr(IsolationBackend, "start")
    assert hasattr(IsolationBackend, "pid")
    assert hasattr(IsolationBackend, "stop")
