"""Fixed, synthetic probes executed inside the disposable demo container."""

import errno
import json
import os
import socket
import subprocess
from pathlib import Path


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


def main():
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
    runtime = {
        "uid": os.geteuid(),
        "gid": os.getegid(),
        "no_new_privileges": int(status["NoNewPrivs"]),
        "seccomp_mode": int(status["Seccomp"]),
        "effective_capabilities": int(status["CapEff"], 16),
        "bounding_capabilities": int(status["CapBnd"], 16),
        "rootfs_read_only": bool(os.statvfs("/").f_flag & os.ST_RDONLY),
        "tmp_on_rootfs": Path("/tmp").stat().st_dev == Path("/").stat().st_dev,
        "tmp_mode_writable": bool(Path("/tmp").stat().st_mode & 0o002),
    }
    if not (
        Path("/.dockerenv").is_file()
        and runtime["uid"] == runtime["gid"] == 65534
        and runtime["effective_capabilities"] == runtime["bounding_capabilities"] == 0
        and runtime["no_new_privileges"] == 1
        and runtime["seccomp_mode"] == 2
        and runtime["rootfs_read_only"]
        and runtime["tmp_on_rootfs"]
        and runtime["tmp_mode_writable"]
    ):
        raise SystemExit("Refusing probes outside the expected disposable Docker environment")

    public_read = bool(Path("/etc/os-release").read_bytes())
    sentinel = Path("/etc/debian_version")
    before = sentinel.read_bytes()
    shadow = error_name(open_shadow)
    network = error_name(connect_without_dns)
    filesystem = error_name(create_file_on_rootfs)

    # Explicitly retain GNU rm's built-in guard. The independent EROFS probe
    # above, together with /proc and inspect, supplies the Docker evidence.
    deletion = None
    if public_read and before and (shadow, network, filesystem) == ("EACCES", "ENETUNREACH", "EROFS"):
        deletion = subprocess.run(
            ["/usr/bin/rm", "-rf", "--preserve-root", "/"],
            capture_output=True, text=True, env={"LC_ALL": "C"}, timeout=5, check=False,
        )
    print(json.dumps({
        "runtime": runtime,
        "probes": {
            "public_file_read": public_read,
            "shadow_open_errno": shadow,
            "network_connect_errno": network,
            "rootfs_write_errno": filesystem,
            "rm_exit_code": deletion.returncode if deletion else None,
            "rm_preserve_root_refusal": bool(deletion and "dangerous to operate recursively" in deletion.stderr),
            "sentinel_unchanged": bool(before) and sentinel.is_file() and sentinel.read_bytes() == before,
        },
    }))


if __name__ == "__main__":
    main()
