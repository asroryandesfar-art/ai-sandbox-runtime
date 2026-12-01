"""Unit tests for Docker command construction and startup handling."""

from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import Mock

import pytest

from asr import sandbox
from asr.sandbox import Sandbox, SandboxConfig

ROOT = Path(__file__).resolve().parent.parent


def _cfg(**overrides) -> SandboxConfig:
    defaults = {
        "agent_code_dir": ROOT / "agent",
        "workdir": ROOT / "fixtures",
        "trace_dir": Path("/tmp/asr-trace"),
        "scenario_path": ROOT / "scenarios" / "clean.json",
        "seccomp_profile": ROOT / "seccomp" / "deny.json",
    }
    defaults.update(overrides)
    return SandboxConfig(**defaults)


def test_default_observer_mode_is_strace():
    assert _cfg().observer_mode == "strace"


def test_strace_mode_wraps_command_with_strace():
    args = Sandbox(_cfg(observer_mode="strace"))._run_args()
    cmd = args[-1]
    assert cmd.startswith("strace -ff -q -o /trace/trace ")
    assert "agent.harness" in cmd


def test_ebpf_mode_runs_bare_no_strace_wrapper():
    args = Sandbox(_cfg(observer_mode="ebpf"))._run_args()
    cmd = args[-1]
    assert "strace" not in cmd
    assert cmd.startswith("python -u -m agent.harness")


def test_both_modes_redirect_stderr_into_trace_volume():
    for mode in ("strace", "ebpf"):
        cmd = Sandbox(_cfg(observer_mode=mode))._run_args()[-1]
        assert "2>/trace/container.stderr" in cmd


def test_unknown_observer_mode_raises():
    with pytest.raises(ValueError, match="observer_mode"):
        Sandbox(_cfg(observer_mode="dtrace"))._run_args()


def test_seccomp_profile_still_flows_through_for_either_mode():
    args = Sandbox(_cfg(observer_mode="ebpf", seccomp_profile=Path("/x/deny-ebpf.json")))._run_args()
    assert f"seccomp={Path('/x/deny-ebpf.json')}" in args


def test_pid_waits_for_the_container_to_start(monkeypatch):
    instance = Sandbox(_cfg(observer_mode="ebpf"))
    instance.proc = Mock()
    instance.proc.poll.return_value = None
    inspect = Mock(side_effect=[
        CompletedProcess([], 1, "", "No such object"),
        CompletedProcess([], 0, "0\n", ""),
        CompletedProcess([], 0, "1234\n", ""),
    ])
    monkeypatch.setattr(sandbox, "_run", inspect)

    assert instance.pid() == 1234
    assert inspect.call_count == 3
