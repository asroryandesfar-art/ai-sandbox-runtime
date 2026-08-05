"""Strace observer: parses strace output into normalized substrate events.

Classifies syscalls into three categories:

  - file:     open, openat, creat, unlink, unlinkat, rename, renameat
  - network:  socket, connect, bind, sendto, recvfrom
  - process:  fork, vfork, clone, execve

The result of each call is captured (an errno like ``EACCES`` / ``ENETUNREACH``
on failure, or ``OK`` on success) so the report can show which substrate
operations were actually blocked.
"""

from __future__ import annotations

import re
from pathlib import Path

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
