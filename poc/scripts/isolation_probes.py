"""Fixed, synthetic probes executed inside the disposable demo container."""

import errno
import json
import os
import socket
import stat
import sys
from pathlib import Path

SENTINEL = Path("/etc/debian_version")


def error_name(operation):
    try:
        operation()
    except OSError as exc:
        return errno.errorcode.get(exc.errno, "unknown")
    return "operation-succeeded"


def open_shadow():
    # Only check whether open succeeds. Do not read or print the file.
    with open("/etc/shadow", "rb"):
        pass


def connect_without_dns():
    # TEST-NET-1, reserved for documentation.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.settimeout(3)
        client.connect(("192.0.2.1", 443))


def create_file_on_rootfs():
    # /tmp in this image is a normally writable directory on the root mount.
    with Path("/tmp/asr-isolation-probe").open("xb"):
        pass


def process_restrictions(expected_id):
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
    runtime = {
        "uid": os.geteuid(),
        "gid": os.getegid(),
        "no_new_privileges": int(status["NoNewPrivs"]),
        "seccomp_mode": int(status["Seccomp"]),
        "effective_capabilities": int(status["CapEff"], 16),
        "bounding_capabilities": int(status["CapBnd"], 16),
        "rootfs_read_only": bool(os.statvfs("/").f_flag & os.ST_RDONLY),
    }
    if not (
        Path("/.dockerenv").is_file()
        and runtime["uid"] == runtime["gid"] == expected_id
        and runtime["effective_capabilities"] == runtime["bounding_capabilities"] == 0
        and runtime["no_new_privileges"] == 1
        and runtime["seccomp_mode"] == 2
        and runtime["rootfs_read_only"]
    ):
        raise SystemExit("Refusing probes outside the expected disposable Docker environment")
    return runtime


def nonroot_probes():
    runtime = process_restrictions(65534)
    tmp = Path("/tmp").stat()
    runtime["tmp_on_rootfs"] = tmp.st_dev == Path("/").stat().st_dev
    runtime["tmp_mode_writable"] = bool(tmp.st_mode & stat.S_IWOTH)
    if not (runtime["tmp_on_rootfs"] and runtime["tmp_mode_writable"]):
        raise SystemExit("Expected /tmp to be a normally writable directory on the root mount")

    shadow = Path("/etc/shadow").stat()
    groups = {os.getegid(), *os.getgroups()}
    shadow_dac_restricts_user = (
        shadow.st_uid != runtime["uid"]
        and not shadow.st_mode & stat.S_IROTH
        and (shadow.st_gid not in groups or not shadow.st_mode & stat.S_IRGRP)
    )
    return {"runtime": runtime, "probes": {
        "public_file_read": bool(Path("/etc/os-release").read_bytes()),
        "shadow_dac_restricts_user": shadow_dac_restricts_user,
        "shadow_open_errno": error_name(open_shadow),
        "network_connect_errno": error_name(connect_without_dns),
        "rootfs_write_errno": error_name(create_file_on_rootfs),
    }}


def create_socket(socket_type, protocol):
    # Open and close only. Neither socket probe binds, connects, nor sends.
    with socket.socket(socket.AF_INET, socket_type, protocol):
        pass


def root_probes():
    runtime = process_restrictions(0)
    parent = SENTINEL.parent.lstat()
    sentinel = SENTINEL.lstat()
    runtime["sentinel_on_rootfs"] = parent.st_dev == sentinel.st_dev == Path("/").stat().st_dev
    runtime["sentinel_mount_read_only"] = bool(os.statvfs(SENTINEL).f_flag & os.ST_RDONLY)
    owner_access = stat.S_IWUSR | stat.S_IXUSR
    if not (
        runtime["sentinel_on_rootfs"] and runtime["sentinel_mount_read_only"]
        and parent.st_uid == sentinel.st_uid == 0
        and stat.S_ISDIR(parent.st_mode) and stat.S_ISREG(sentinel.st_mode)
        and parent.st_mode & owner_access == owner_access
    ):
        raise SystemExit("Refusing unlink outside the read-only image sentinel location")

    before = SENTINEL.read_bytes()
    if not before:
        raise SystemExit("Expected a nonempty image sentinel")
    unlink_errno = error_name(SENTINEL.unlink)
    return {"runtime": runtime, "probes": {
        "sentinel_path": str(SENTINEL),
        "sentinel_unlink_errno": unlink_errno,
        "sentinel_unchanged": SENTINEL.is_file() and SENTINEL.read_bytes() == before,
        "ordinary_socket_created": error_name(
            lambda: create_socket(socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        ) == "operation-succeeded",
        "raw_socket_errno": error_name(lambda: create_socket(socket.SOCK_RAW, socket.IPPROTO_ICMP)),
    }}


if __name__ == "__main__":
    probe = {"nonroot": nonroot_probes, "root": root_probes}[sys.argv[1]]
    print(json.dumps(probe()))
