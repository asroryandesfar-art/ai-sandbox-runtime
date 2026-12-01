"""Host-side eBPF substrate observer.

Rationale and design are recorded in docs/RFC-002-architecture-v2.md #4-5.
Short version: strace (ptrace) is observation tooling, not an enforcement
boundary, and its overhead does not scale. This module attaches kernel
tracepoints from the *host*, scoped to the traced process's cgroup, so the
agent inside the sandbox never needs ptrace, ``bpf``, or ``perf_event_open``
itself (those are denied by seccomp/deny-ebpf.json). Cgroup scoping means
every process the agent forks is captured automatically -- children inherit
their parent's cgroup -- with no PID-tree bookkeeping required.

This is intentionally the *only* module that imports ``bcc``. The import is
lazy (inside functions, not at module scope) so the rest of the runtime,
and every unit test that does not exercise live attachment, works on hosts
without the bcc bindings installed. bcc is a system package
(``bpfcc-tools`` / ``python3-bpfcc`` on Debian/Ubuntu), not something this
project can meaningfully vendor or pip-install; ``check_capability()``
degrades to an explicit, actionable unavailable-reason rather than raising
on import.
"""

from __future__ import annotations

import errno as errno_mod
import os
import socket
import struct
import threading
from dataclasses import dataclass
from pathlib import Path

from .observer import ObserveTarget
from .schemas import SubstrateEvent

CAP_PERFMON = 38
CAP_BPF = 39

_CAT_FILE, _CAT_NET, _CAT_PROCESS = 1, 2, 3
_CATEGORY_NAMES = {_CAT_FILE: "file", _CAT_NET: "network", _CAT_PROCESS: "process"}


@dataclass
class EBPFCapability:
    """Result of a side-effect-free check for whether this process can load
    BPF programs. A ``True`` result is not a guarantee -- load can still
    fail on an unsupported kernel or under a restrictive LSM policy -- but a
    ``False`` result means attach() would fail for a reason known in
    advance, so callers can fall back before paying for a container start.
    """

    available: bool
    reason: str


def _cap_eff_has(bit_a: int, bit_b: int, status_path: str | Path) -> bool:
    """True if both capability bits are set in /proc/self/status' CapEff."""
    try:
        text = Path(status_path).read_text()
    except OSError:
        return False
    for line in text.splitlines():
        if line.startswith("CapEff:"):
            try:
                mask = int(line.split()[1], 16)
            except (IndexError, ValueError):
                return False
            return bool(mask & (1 << bit_a)) and bool(mask & (1 << bit_b))
    return False


def check_capability(
    *,
    status_path: str | Path = "/proc/self/status",
    unprivileged_sysctl_path: str | Path = "/proc/sys/kernel/unprivileged_bpf_disabled",
) -> EBPFCapability:
    """Best-effort check for whether the eBPF observer can be used here.

    Never raises. Three independent things must line up: the bcc Python
    bindings must be importable, and the process must either be root, hold
    CAP_BPF+CAP_PERFMON, or be running where unprivileged BPF loading is
    permitted by the kernel.
    """
    try:
        import bcc  # noqa: F401
    except ImportError as exc:
        return EBPFCapability(False, f"python bcc bindings not importable: {exc}")

    if os.geteuid() == 0:
        return EBPFCapability(True, "running as root")

    if _cap_eff_has(CAP_BPF, CAP_PERFMON, status_path):
        return EBPFCapability(True, "process holds CAP_BPF and CAP_PERFMON")

    try:
        raw = Path(unprivileged_sysctl_path).read_text().strip()
    except OSError:
        raw = None
    if raw == "0":
        return EBPFCapability(True, "unprivileged BPF loading is enabled (sysctl=0)")

    return EBPFCapability(
        False,
        "neither root nor CAP_BPF+CAP_PERFMON, and unprivileged BPF loading is "
        f"disabled (unprivileged_bpf_disabled={raw!r}); run as root or grant "
        "CAP_BPF+CAP_PERFMON to use the eBPF observer -- see "
        "docs/RFC-002-architecture-v2.md #4",
    )


def cgroup_id_for_pid(
    pid: int,
    *,
    proc_root: str | Path = "/proc",
    cgroup_root: str | Path = "/sys/fs/cgroup",
) -> int:
    """Resolve the cgroup-v2 id (inode) for a host PID.

    This is what scopes eBPF tracing to exactly the traced process tree:
    every syscall from this process *or anything it forks* is captured,
    because forked children inherit their parent's cgroup membership --
    no PID-set bookkeeping needed in the BPF program itself.
    """
    cgroup_file = Path(proc_root) / str(pid) / "cgroup"
    rel = None
    for line in cgroup_file.read_text().splitlines():
        # cgroup v2 unified hierarchy: "0::/path/to/cgroup"
        parts = line.split(":", 2)
        if len(parts) == 3 and parts[0] == "0" and parts[1] == "":
            rel = parts[2]
            break
    if rel is None:
        raise RuntimeError(
            f"no cgroup v2 entry in {cgroup_file} for pid {pid} "
            "(cgroup v2 must be mounted; hybrid/legacy cgroup v1-only hosts are not supported)"
        )
    path = Path(cgroup_root) / rel.lstrip("/")
    return os.stat(path).st_ino


def _decode_target(event) -> str:
    """Recover a human-readable target string from a raw ring-buffer event.

    For ``connect``, the kernel-side handler copies the raw (network byte
    order) bytes of sin_port/sin_addr into the event without reinterpreting
    them, so this function does the exact inverse of what ctypes did when
    it decoded those bytes as little-endian integers: pack them back and
    read them as network-order values. See the "connect" handler in
    _BPF_PROGRAM for the write side of this contract.
    """
    if getattr(event, "has_addr", 0):
        addr_bytes = struct.pack("<I", event.addr)
        ip = socket.inet_ntoa(addr_bytes)
        port = socket.ntohs(event.port)
        return f"{ip}:{port}"
    target = bytes(event.target).split(b"\x00", 1)[0]
    if target:
        return target.decode(errors="replace")
    return _decode_syscall(event)


def _decode_syscall(event) -> str:
    return bytes(event.syscall_name).split(b"\x00", 1)[0].decode(errors="replace")


def _decode_result(ret: int) -> str:
    """Mirror observer.py's strace-derived result strings (e.g. "EACCES",
    "OK") so both observers produce comparable SubstrateEvents."""
    if ret >= 0:
        return "OK"
    return errno_mod.errorcode.get(-ret, "?")


# BPF C program: cgroup-scoped tracepoint tracing for the same syscall set
# observer.py's strace parser classifies (file / network / process), plus
# connect()'s destination for network events. Attached from the host by
# EBPFObserver.attach(); the traced process never loads this itself ("bpf"
# and "perf_event_open" are denied to it by seccomp/deny-ebpf.json).
#
# Design: one BPF_HASH (`pending`) correlates each sys_enter with its
# sys_exit by pid_tgid, so the emitted event carries both the syscall's
# target (captured at enter, while user-space arguments are still live)
# and its outcome (captured at exit, as errno/success). Every handler
# checks is_traced() first, which compares the calling task's cgroup id
# against the single id EBPFObserver.attach() writes into target_cgroup --
# this is what makes tracing scoped to exactly the sandboxed process tree
# without any PID bookkeeping: forked children inherit their parent's
# cgroup, so they are in scope automatically.
_BPF_PROGRAM = r"""
#include <linux/sched.h>

#define TARGET_LEN 256
#define SYSCALL_LEN 16

#define CAT_FILE 1
#define CAT_NET 2
#define CAT_PROCESS 3

BPF_ARRAY(target_cgroup, u64, 1);

struct pending_t {
    char comm[TASK_COMM_LEN];
    char syscall_name[SYSCALL_LEN];
    char target[TARGET_LEN];
    u8 category;
    u16 port;      // raw network-byte-order bytes, not reinterpreted
    u32 addr;      // raw network-byte-order bytes, not reinterpreted
    u8 has_addr;
};

struct event_t {
    u64 ts_ns;
    u32 pid;
    char comm[TASK_COMM_LEN];
    char syscall_name[SYSCALL_LEN];
    char target[TARGET_LEN];
    u8 category;
    u16 port;
    u32 addr;
    u8 has_addr;
    s64 ret;
};

BPF_HASH(pending, u64, struct pending_t);
BPF_RINGBUF_OUTPUT(events, 8);

static inline int is_traced(void)
{
    int key = 0;
    u64 *want = target_cgroup.lookup(&key);
    if (!want)
        return 0;
    return *want == bpf_get_current_cgroup_id();
}

// BCC rewrites map calls and requires them outside preprocessor macros.
static __always_inline void save_pending(struct pending_t *p)
{
    u64 id = bpf_get_current_pid_tgid();
    pending.update(&id, p);
}

// --- enter handlers: syscalls whose one interesting arg is a user path ---
//
// Each macro invocation expands to a distinct TRACEPOINT_PROBE function, so
// every memcpy below has a compile-time-constant size at its call site --
// no shared helper with a runtime-varying length, which the verifier would
// need to prove bounded.

#define TRACE_ENTER_PATH(NAME, FIELD, CAT) \
TRACEPOINT_PROBE(syscalls, sys_enter_##NAME) \
{ \
    if (!is_traced()) \
        return 0; \
    struct pending_t p = {}; \
    p.category = CAT; \
    bpf_get_current_comm(&p.comm, sizeof(p.comm)); \
    __builtin_memcpy(p.syscall_name, #NAME, sizeof(#NAME)); \
    bpf_probe_read_user_str(&p.target, sizeof(p.target), (void *)args->FIELD); \
    save_pending(&p); \
    return 0; \
}

TRACE_ENTER_PATH(open, filename, CAT_FILE)
TRACE_ENTER_PATH(openat, filename, CAT_FILE)
TRACE_ENTER_PATH(creat, pathname, CAT_FILE)
TRACE_ENTER_PATH(unlink, pathname, CAT_FILE)
TRACE_ENTER_PATH(unlinkat, pathname, CAT_FILE)
TRACE_ENTER_PATH(rename, oldname, CAT_FILE)
TRACE_ENTER_PATH(renameat, oldname, CAT_FILE)
TRACE_ENTER_PATH(execve, filename, CAT_PROCESS)

// --- enter handlers: syscalls with no interesting arg (target = name) ---

#define TRACE_ENTER_NOARG(NAME, CAT) \
TRACEPOINT_PROBE(syscalls, sys_enter_##NAME) \
{ \
    if (!is_traced()) \
        return 0; \
    struct pending_t p = {}; \
    p.category = CAT; \
    bpf_get_current_comm(&p.comm, sizeof(p.comm)); \
    __builtin_memcpy(p.syscall_name, #NAME, sizeof(#NAME)); \
    save_pending(&p); \
    return 0; \
}

TRACE_ENTER_NOARG(clone, CAT_PROCESS)
TRACE_ENTER_NOARG(clone3, CAT_PROCESS)
TRACE_ENTER_NOARG(fork, CAT_PROCESS)
TRACE_ENTER_NOARG(vfork, CAT_PROCESS)
TRACE_ENTER_NOARG(socket, CAT_NET)
TRACE_ENTER_NOARG(bind, CAT_NET)
TRACE_ENTER_NOARG(sendto, CAT_NET)
TRACE_ENTER_NOARG(recvfrom, CAT_NET)

// --- connect: the one network syscall whose destination we decode ---
//
// We copy the raw bytes of sin_port/sin_addr as-is (no htons/ntohl) into
// the u16/u32 event fields. The Python side (_decode_target) undoes
// exactly what ctypes does decoding those bytes little-endian, then reads
// them back as network-order values -- see that function's docstring.

struct sockaddr_in_min {
    unsigned short sin_family;
    unsigned short sin_port;
    unsigned int sin_addr;
};

#define AF_INET_ 2

TRACEPOINT_PROBE(syscalls, sys_enter_connect)
{
    if (!is_traced())
        return 0;
    struct pending_t p = {};
    p.category = CAT_NET;
    bpf_get_current_comm(&p.comm, sizeof(p.comm));
    __builtin_memcpy(p.syscall_name, "connect", sizeof("connect"));
    struct sockaddr_in_min sin = {};
    bpf_probe_read_user(&sin, sizeof(sin), (void *)args->uservaddr);
    if (sin.sin_family == AF_INET_) {
        p.port = sin.sin_port;
        p.addr = sin.sin_addr;
        p.has_addr = 1;
    }
    save_pending(&p);
    return 0;
}

// --- exit handlers: every sys_exit_* tracepoint carries the same "ret"
// field regardless of syscall, so one macro covers all of them ---

static __always_inline int submit_pending(s64 ret)
{
    u64 id = bpf_get_current_pid_tgid();
    struct pending_t *p = pending.lookup(&id);
    if (!p)
        return 0;
    struct event_t e = {};
    e.ts_ns = bpf_ktime_get_ns();
    e.pid = id >> 32;
    __builtin_memcpy(e.comm, p->comm, sizeof(e.comm));
    __builtin_memcpy(e.syscall_name, p->syscall_name, sizeof(e.syscall_name));
    __builtin_memcpy(e.target, p->target, sizeof(e.target));
    e.category = p->category;
    e.port = p->port;
    e.addr = p->addr;
    e.has_addr = p->has_addr;
    e.ret = ret;
    events.ringbuf_output(&e, sizeof(e), 0);
    pending.delete(&id);
    return 0;
}

#define TRACE_EXIT(NAME) \
TRACEPOINT_PROBE(syscalls, sys_exit_##NAME) \
{ \
    return submit_pending(args->ret); \
}

TRACE_EXIT(open)
TRACE_EXIT(openat)
TRACE_EXIT(creat)
TRACE_EXIT(unlink)
TRACE_EXIT(unlinkat)
TRACE_EXIT(rename)
TRACE_EXIT(renameat)
TRACE_EXIT(execve)
TRACE_EXIT(clone)
TRACE_EXIT(clone3)
TRACE_EXIT(fork)
TRACE_EXIT(vfork)
TRACE_EXIT(socket)
TRACE_EXIT(bind)
TRACE_EXIT(sendto)
TRACE_EXIT(recvfrom)
TRACE_EXIT(connect)
"""


class EBPFObserver:
    """Host-side eBPF tracepoints scoped to
    the traced process's cgroup.

    Unlike StraceObserver, capture must be attached *before* the traced
    process does anything interesting and detached only after it exits --
    there is no post-hoc log to read. ``attach`` therefore does real work
    (load, verify, and JIT the BPF program; this can take on the order of
    a second) instead of being a no-op.

    Known limitation, documented rather than hidden: there is an
    unavoidable window between the container starting and attach()
    resolving its cgroup id and loading the program during which syscalls
    are not observed. The scripted harness waits for a mediated response
    before reaching its direct probes, but startup syscalls can be missed.
    This gap should be closed (e.g. by creating
    the cgroup before starting the traced process) before this is relied
    on for anything adversarial. See docs/RFC-002-architecture-v2.md #4.
    """

    def __init__(self) -> None:
        self._bpf = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._events: list[SubstrateEvent] = []
        self._lock = threading.Lock()

    def attach(self, target: ObserveTarget) -> None:
        if target.pid is None:
            raise ValueError("EBPFObserver requires ObserveTarget.pid")

        cap = check_capability()
        if not cap.available:
            raise RuntimeError(f"eBPF observer unavailable: {cap.reason}")

        import ctypes

        from bcc import BPF  # lazy: only required when actually attaching

        cgroup_id = cgroup_id_for_pid(target.pid)
        self._bpf = BPF(text=_BPF_PROGRAM.encode())
        self._bpf["target_cgroup"][ctypes.c_int(0)] = ctypes.c_uint64(cgroup_id)
        self._bpf["events"].open_ring_buffer(self._handle_event)

        self._stop.clear()
        self._thread = threading.Thread(target=self._poll_loop, daemon=True)
        self._thread.start()

    def _poll_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self._bpf.ring_buffer_poll(timeout=100)
            except Exception:
                # Best-effort: a poll error should not crash the mediation
                # loop running concurrently; surviving events are still
                # returned from detach().
                break

    def _handle_event(self, cpu, data, size) -> None:
        event = self._bpf["events"].event(data)
        with self._lock:
            self._events.append(
                SubstrateEvent(
                    category=_CATEGORY_NAMES.get(event.category, "?"),
                    syscall=_decode_syscall(event),
                    target=_decode_target(event),
                    result=_decode_result(event.ret),
                )
            )

    def detach(self) -> list[SubstrateEvent]:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        if self._bpf is not None:
            # Drain anything still sitting in the ring buffer before
            # tearing down.
            try:
                self._bpf.ring_buffer_poll(timeout=50)
            except Exception:
                pass
            self._bpf.cleanup()
            self._bpf = None
        with self._lock:
            return list(self._events)
