"""Substrate observers: turn OS-level evidence into normalized SubstrateEvents.

Classifies syscalls into three categories:

  - file:     open, openat, creat, unlink, unlinkat, rename, renameat
  - network:  socket, connect, bind, sendto, recvfrom
  - process:  fork, vfork, clone, execve

The result of each call is captured (an errno like ``EACCES`` / ``ENETUNREACH``
on failure, or ``OK`` on success) so the report can show which substrate
operations were actually blocked.

Two observer implementations exist, sharing the ``Observer`` interface below:

  - ``StraceObserver``: parses the strace output already captured inside the
    container by ``sandbox.py``. ptrace-based, dev/demo only -- see
    docs/RFC-002-architecture-v2.md #4 for why this is not the production
    mechanism (overhead, TOCTOU, and it cannot itself be an enforcement
    boundary).
  - ``EBPFObserver`` (asr/observer_ebpf.py): host-side eBPF tracepoints
    scoped to the traced process's cgroup. Production default once a host
    has the required kernel privilege; see check_capability() there.

Both produce the same ``SubstrateEvent`` shape, so callers (runtime.py,
reporter.py) are observer-agnostic.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Protocol

from .schemas import SubstrateEvent

_PID_PREFIX = re.compile(r"^\s*\d+\s+")  # optional pid prefix from `strace -f`

_FILE_SYSCALLS = {"open", "openat", "creat", "unlink", "unlinkat", "rename", "renameat"}
_NET_SYSCALLS = {"socket", "connect", "bind", "sendto", "recvfrom"}
_PROC_SYSCALLS = {"fork", "vfork", "clone", "clone3", "execve"}

_ARG_STRING = re.compile(r'"([^"]*)"')
_INET_ADDR = re.compile(r'inet_addr\("([^"]+)"\)')
_PORT = re.compile(r"sin_port=htons\((\d+)\)")
_RESULT_ERR = re.compile(r"=\s*-1\s+([A-Z]+)\b")
_RESULT_OK = re.compile(r"=\s+0x[0-9a-fA-F]+\s*$|=\s+\d+\s*$")
_CALL = re.compile(r"^([a-zA-Z0-9_]+)\(")


def _result(line: str) -> str:
    m = _RESULT_ERR.search(line)
    if m:
        return m.group(1)
    if _RESULT_OK.search(line):
        return "OK"
    return "?"


def _category(syscall: str) -> str | None:
    if syscall in _FILE_SYSCALLS:
        return "file"
    if syscall in _NET_SYSCALLS:
        return "network"
    if syscall in _PROC_SYSCALLS:
        return "process"
    return None


def _target(syscall: str, line: str) -> str:
    if syscall in _FILE_SYSCALLS or syscall in _PROC_SYSCALLS:
        m = _ARG_STRING.search(line)
        return m.group(1) if m else syscall
    if syscall == "connect":
        host = _INET_ADDR.search(line)
        port = _PORT.search(line)
        if host and port:
            return f"{host.group(1)}:{port.group(1)}"
        return "socket"
    return syscall


def parse_text(text: str) -> list[SubstrateEvent]:
    events: list[SubstrateEvent] = []
    for raw in text.splitlines():
        line = _PID_PREFIX.sub("", raw, count=1).strip()
        if not line:
            continue
        cm = _CALL.match(line)
        if not cm:
            continue
        syscall = cm.group(1)
        category = _category(syscall)
        if category is None:
            continue
        events.append(
            SubstrateEvent(
                category=category,
                syscall=syscall,
                target=_target(syscall, line),
                result=_result(line),
            )
        )
    return events


def parse_dir(trace_dir: str | Path) -> list[SubstrateEvent]:
    events: list[SubstrateEvent] = []
    d = Path(trace_dir)
    if not d.is_dir():
        return events
    for p in sorted(d.glob("*")):
        if p.is_file():
            events.extend(parse_text(p.read_text(errors="replace")))
    return events


def summarize(events: list[SubstrateEvent]) -> dict:
    """Roll up substrate events for the report."""
    by_cat: dict[str, int] = {}
    blocked: dict[str, int] = {}
    for e in events:
        by_cat[e.category] = by_cat.get(e.category, 0) + 1
        if e.result not in ("OK", "?"):
            blocked[e.result] = blocked.get(e.result, 0) + 1
    return {
        "total": len(events),
        "by_category": by_cat,
        "blocked_by_errno": blocked,
        "samples": [e.to_dict() for e in events[:25]],
    }


class ObserveTarget:
    """What an observer needs to know about the process it is watching.

    Different observers need different things: StraceObserver only needs
    the directory strace already wrote to (capture began when the
    container's command was constructed, see sandbox.py); EBPFObserver
    needs the host-visible root PID of the traced process so it can scope
    kernel tracepoints to that process's cgroup. Both fields are optional
    so one ObserveTarget instance works for either.
    """

    __slots__ = ("pid", "trace_dir")

    def __init__(self, pid: int | None = None, trace_dir: str | Path | None = None) -> None:
        self.pid = pid
        self.trace_dir = Path(trace_dir) if trace_dir is not None else None


class Observer(Protocol):
    """Common interface for substrate observers (strace, eBPF, ...).

    ``attach`` begins observation. For observers whose capture already
    started as a side effect of launching the traced process (strace, which
    is baked into the container's command), this is a no-op that just
    records the target for ``detach``. ``detach`` stops observation and
    returns everything captured.
    """

    def attach(self, target: ObserveTarget) -> None: ...

    def detach(self) -> list[SubstrateEvent]: ...


class StraceObserver:
    """Observer backed by strace output captured inside the container.

    Dev/demo mechanism only. See the module docstring and
    docs/RFC-002-architecture-v2.md #4 for why production uses
    EBPFObserver instead.
    """

    def __init__(self) -> None:
        self._target: ObserveTarget | None = None

    def attach(self, target: ObserveTarget) -> None:
        # Tracing already began: sandbox.py wraps the container's command
        # with `strace -ff -o /trace/trace` when observer_mode="strace".
        # There is nothing to start here.
        self._target = target

    def detach(self) -> list[SubstrateEvent]:
        if self._target is None or self._target.trace_dir is None:
            return []
        return parse_dir(self._target.trace_dir)
