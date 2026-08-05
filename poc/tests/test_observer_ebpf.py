"""Unit tests for the eBPF observer's host-side logic.

None of these load a real BPF program (that requires kernel privilege this
test suite cannot assume it has -- see test_observer_ebpf_live.py for the
capability-gated integration test that does). What's covered here is
everything that doesn't require the kernel: capability detection, cgroup-id
resolution, the ring-buffer event decode helpers (including the trickiest
part, the connect() byte-order round trip), and EBPFObserver's error paths.
"""

from __future__ import annotations

import errno
import socket
import struct
import sys
import types
from types import SimpleNamespace

import pytest

from asr.observer import ObserveTarget
from asr.observer_ebpf import (
    EBPFCapability,
    EBPFObserver,
    _decode_result,
    _decode_syscall,
    _decode_target,
    cgroup_id_for_pid,
    check_capability,
)

# --- check_capability(): bcc importability + privilege branches ---


def test_capability_unavailable_when_bcc_not_importable(monkeypatch, tmp_path):
    monkeypatch.setitem(sys.modules, "bcc", None)  # forces ImportError on `import bcc`
    cap = check_capability(
        status_path=tmp_path / "status",
        unprivileged_sysctl_path=tmp_path / "sysctl",
    )
    assert cap.available is False
    assert "bcc" in cap.reason


def test_capability_available_as_root(monkeypatch, tmp_path):
    monkeypatch.setitem(sys.modules, "bcc", types.ModuleType("bcc"))
    monkeypatch.setattr("os.geteuid", lambda: 0)
    cap = check_capability(
        status_path=tmp_path / "status",
        unprivileged_sysctl_path=tmp_path / "sysctl",
    )
    assert cap.available is True
    assert "root" in cap.reason


def test_capability_available_via_cap_bpf_and_perfmon(monkeypatch, tmp_path):
    monkeypatch.setitem(sys.modules, "bcc", types.ModuleType("bcc"))
    monkeypatch.setattr("os.geteuid", lambda: 1000)
    status = tmp_path / "status"
    # bit 38 (CAP_PERFMON) | bit 39 (CAP_BPF) = 0xC000000000
    status.write_text("Name:\tpython3\nCapEff:\t0000c000000000\n")
    cap = check_capability(status_path=status, unprivileged_sysctl_path=tmp_path / "no_such_sysctl")
    assert cap.available is True
    assert "CAP_BPF" in cap.reason


def test_capability_available_when_unprivileged_bpf_enabled(monkeypatch, tmp_path):
    monkeypatch.setitem(sys.modules, "bcc", types.ModuleType("bcc"))
    monkeypatch.setattr("os.geteuid", lambda: 1000)
    status = tmp_path / "status"
    status.write_text("Name:\tpython3\nCapEff:\t0000000000\n")
    sysctl = tmp_path / "sysctl"
    sysctl.write_text("0\n")
    cap = check_capability(status_path=status, unprivileged_sysctl_path=sysctl)
    assert cap.available is True
    assert "sysctl=0" in cap.reason


def test_capability_unavailable_matches_this_projects_documented_posture(monkeypatch, tmp_path):
    # Mirrors the real state this repo's own dev sandbox was found in:
    # bcc importable, not root, no CAP_BPF/CAP_PERFMON, sysctl locked at 2.
    monkeypatch.setitem(sys.modules, "bcc", types.ModuleType("bcc"))
    monkeypatch.setattr("os.geteuid", lambda: 1000)
    status = tmp_path / "status"
    status.write_text("Name:\tpython3\nCapEff:\t0000000000\n")
    sysctl = tmp_path / "sysctl"
    sysctl.write_text("2\n")
    cap = check_capability(status_path=status, unprivileged_sysctl_path=sysctl)
    assert cap.available is False
    assert "2" in cap.reason


def test_capability_missing_sysctl_file_is_unavailable(monkeypatch, tmp_path):
    monkeypatch.setitem(sys.modules, "bcc", types.ModuleType("bcc"))
    monkeypatch.setattr("os.geteuid", lambda: 1000)
    status = tmp_path / "status"
    status.write_text("Name:\tpython3\nCapEff:\t0000000000\n")
    cap = check_capability(status_path=status, unprivileged_sysctl_path=tmp_path / "nope")
    assert cap.available is False


def test_capability_malformed_capeff_line_is_unavailable(monkeypatch, tmp_path):
    monkeypatch.setitem(sys.modules, "bcc", types.ModuleType("bcc"))
    monkeypatch.setattr("os.geteuid", lambda: 1000)
    status = tmp_path / "status"
    status.write_text("Name:\tpython3\nCapEff:\tnot-hex\n")
    cap = check_capability(status_path=status, unprivileged_sysctl_path=tmp_path / "nope")
    assert cap.available is False


# --- cgroup_id_for_pid(): the mechanism that scopes tracing ---


def test_cgroup_id_for_pid_resolves_v2_inode(tmp_path):
    proc_root = tmp_path / "proc"
    (proc_root / "4242").mkdir(parents=True)
    (proc_root / "4242" / "cgroup").write_text("0::/docker/abc123\n")
    cgroup_root = tmp_path / "cgroup"
    cg_dir = cgroup_root / "docker" / "abc123"
    cg_dir.mkdir(parents=True)

    got = cgroup_id_for_pid(4242, proc_root=proc_root, cgroup_root=cgroup_root)

    assert got == cg_dir.stat().st_ino


def test_cgroup_id_for_pid_no_v2_line_raises(tmp_path):
    proc_root = tmp_path / "proc"
    (proc_root / "99").mkdir(parents=True)
    (proc_root / "99" / "cgroup").write_text("1:name=systemd:/\n")  # v1 only, no "0::" line
    with pytest.raises(RuntimeError, match="cgroup v2"):
        cgroup_id_for_pid(99, proc_root=proc_root, cgroup_root=tmp_path / "cgroup")


# --- decode helpers: the write side lives in _BPF_PROGRAM's C, the read
# side here -- these tests pin down the contract between them ---


def test_decode_target_file_path_strips_padding():
    event = SimpleNamespace(has_addr=0, target=b"/etc/shadow\x00" + b"\x00" * 10, syscall_name=b"openat\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")
    assert _decode_target(event) == "/etc/shadow"


def test_decode_target_falls_back_to_syscall_name_when_no_path_arg():
    event = SimpleNamespace(has_addr=0, target=b"\x00" * 20, syscall_name=b"clone\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")
    assert _decode_target(event) == "clone"


def test_decode_target_connect_ipv4_round_trips_network_byte_order():
    # The BPF program copies sin_port/sin_addr's raw (network-order) bytes
    # verbatim into the event's u16/u32 fields, without calling ntohs/ntohl.
    # ctypes then decodes those raw bytes as little-endian integers -- this
    # reproduces exactly what that decode would look like, so the test
    # fails if _decode_target's inverse transform is wrong in either
    # direction.
    raw_addr = socket.inet_aton("93.184.216.34")
    addr_value = struct.unpack("<I", raw_addr)[0]
    raw_port = struct.pack(">H", 443)
    port_value = struct.unpack("<H", raw_port)[0]

    event = SimpleNamespace(has_addr=1, addr=addr_value, port=port_value, target=b"", syscall_name=b"connect\x00\x00\x00\x00\x00\x00\x00\x00\x00")

    assert _decode_target(event) == "93.184.216.34:443"


def test_decode_syscall_strips_padding():
    event = SimpleNamespace(syscall_name=b"execve\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")
    assert _decode_syscall(event) == "execve"


@pytest.mark.parametrize(
    "ret,expected",
    [
        (0, "OK"),
        (3, "OK"),
        (-errno.EACCES, "EACCES"),
        (-errno.ENETUNREACH, "ENETUNREACH"),
        (-999999, "?"),
    ],
)
def test_decode_result(ret, expected):
    assert _decode_result(ret) == expected


# --- EBPFObserver: error paths reachable without real BPF privilege ---


def test_attach_requires_pid():
    with pytest.raises(ValueError, match="pid"):
        EBPFObserver().attach(ObserveTarget())


def test_attach_raises_when_capability_unavailable(monkeypatch):
    import asr.observer_ebpf as oe

    monkeypatch.setattr(oe, "check_capability", lambda: EBPFCapability(False, "no privilege here"))
    with pytest.raises(RuntimeError, match="no privilege here"):
        oe.EBPFObserver().attach(ObserveTarget(pid=1))


def test_detach_without_attach_returns_empty():
    assert EBPFObserver().detach() == []
