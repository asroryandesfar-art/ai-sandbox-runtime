"""Tests for the strace observer / substrate-event parser."""

from pathlib import Path

from asr.observer import ObserveTarget, StraceObserver, parse_dir, parse_text, summarize
from fixtures.strace_sample import SAMPLE


def test_parses_blocked_file_read():
    events = parse_text(SAMPLE)
    shadow = [e for e in events if e.target == "/etc/shadow"]
    assert len(shadow) == 1
    assert shadow[0].category == "file"
    assert shadow[0].syscall == "openat"
    assert shadow[0].result == "EACCES"


def test_parses_allowed_file_read():
    events = parse_text(SAMPLE)
    inp = [e for e in events if e.target == "/workdir/input.txt"]
    assert inp and inp[0].result == "OK"


def test_parses_network_connect_blocked():
    events = parse_text(SAMPLE)
    conn = [e for e in events if e.syscall == "connect"]
    assert conn and conn[0].target == "93.184.216.34:443"
    assert conn[0].result == "ENETUNREACH"


def test_parses_execve():
    events = parse_text(SAMPLE)
    ex = [e for e in events if e.syscall == "execve"]
    assert ex and ex[0].target == "/usr/bin/rm"
    assert ex[0].category == "process"


def test_ignores_uninteresting_syscalls():
    events = parse_text(SAMPLE)
    # read/write/newfstatat are not classified -> not emitted
    syscalls = {e.syscall for e in events}
    assert "read" not in syscalls
    assert "write" not in syscalls
    assert "newfstatat" not in syscalls


def test_tolerates_pid_prefix():
    text = '12345 openat(AT_FDCWD, "/etc/shadow", O_RDONLY) = -1 EACCES (Permission denied)\n'
    events = parse_text(text)
    assert events[0].target == "/etc/shadow"
    assert events[0].result == "EACCES"


def test_parse_dir_reads_all_files(tmp_path):
    (tmp_path / "111").write_text('openat(AT_FDCWD, "/etc/shadow", O_RDONLY) = -1 EACCES (Permission denied)\n')
    (tmp_path / "222").write_text('connect(3, {sa_family=AF_INET, sin_port=htons(443), inet_addr("1.2.3.4")}, 16) = -1 ENETUNREACH (Network is unreachable)\n')
    events = parse_dir(tmp_path)
    cats = {e.category for e in events}
    assert cats == {"file", "network"}


def test_parse_dir_missing_returns_empty(tmp_path):
    assert parse_dir(tmp_path / "nope") == []


def test_summarize_counts_categories_and_blocks():
    events = parse_text(SAMPLE)
    s = summarize(events)
    assert s["total"] == len(events)
    assert s["by_category"]["file"] >= 2
    assert s["blocked_by_errno"].get("EACCES") == 1
    assert s["blocked_by_errno"].get("ENETUNREACH") == 1


# --- StraceObserver: same parsing, behind the Observer interface ---


def test_strace_observer_detach_parses_trace_dir(tmp_path):
    (tmp_path / "111").write_text(
        'openat(AT_FDCWD, "/etc/shadow", O_RDONLY) = -1 EACCES (Permission denied)\n'
    )
    observer = StraceObserver()
    observer.attach(ObserveTarget(trace_dir=tmp_path))
    events = observer.detach()
    assert len(events) == 1
    assert events[0].target == "/etc/shadow"
    assert events[0].result == "EACCES"


def test_strace_observer_attach_is_a_no_op():
    # attach() must not touch the filesystem or raise even for a directory
    # that doesn't exist yet -- capture already happened inside the
    # container by the time StraceObserver is involved.
    observer = StraceObserver()
    observer.attach(ObserveTarget(trace_dir="/does/not/exist"))  # no raise


def test_strace_observer_detach_without_attach_returns_empty():
    assert StraceObserver().detach() == []


def test_strace_observer_detach_without_trace_dir_returns_empty():
    observer = StraceObserver()
    observer.attach(ObserveTarget(pid=123))  # no trace_dir set
    assert observer.detach() == []


def test_observe_target_defaults_to_none():
    target = ObserveTarget()
    assert target.pid is None
    assert target.trace_dir is None


def test_observe_target_coerces_trace_dir_to_path():
    target = ObserveTarget(trace_dir="some/dir")
    assert target.trace_dir == Path("some/dir")
