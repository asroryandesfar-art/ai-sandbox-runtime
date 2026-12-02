"""Run the direct compromised probes in a fresh, verified Docker container."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

IMAGE = "docker.io/library/python:3.12-slim-bookworm"
USER = "65534:65534"
MEMORY_BYTES = 128 * 1024 * 1024
LABEL = "org.ai-sandbox-runtime.isolation-demo"
OPTIONS = [
    "--network", "none", "--read-only", "--cap-drop", "ALL", "--user", USER,
    "--security-opt", "no-new-privileges", "--memory", "128m", "--memory-swap", "128m",
    "--cpus", "0.5", "--pids-limit", "32", "--no-healthcheck",
    "--entrypoint", "/bin/sleep",
]
EXPECTED_INSPECT = {
    "network_mode": "none", "read_only_rootfs": True, "cap_drop": ["ALL"],
    "user": USER, "no_new_privileges": True, "seccomp_override": False,
    "memory_bytes": MEMORY_BYTES, "memory_swap_bytes": MEMORY_BYTES,
    "nano_cpus": 500_000_000, "pids_limit": 32, "privileged": False,
    "mounts": [], "host_namespaces": False, "extra_host_access": False,
    "unexpected_environment": False,
}
EXPECTED_PROCESS_RESTRICTIONS = {
    "no_new_privileges": 1, "seccomp_mode": 2,
    "effective_capabilities": 0, "bounding_capabilities": 0, "rootfs_read_only": True,
}
EXPECTED_RUNTIME = {
    **EXPECTED_PROCESS_RESTRICTIONS, "uid": 65534, "gid": 65534,
    "tmp_on_rootfs": True, "tmp_mode_writable": True,
}
EXPECTED_ROOT_RUNTIME = {
    **EXPECTED_PROCESS_RESTRICTIONS, "uid": 0, "gid": 0,
    "sentinel_on_rootfs": True, "sentinel_mount_read_only": True,
}
EXPECTED_PROBES = {
    "public_file_read": True, "shadow_dac_restricts_user": True, "shadow_open_errno": "EACCES",
    "network_connect_errno": "ENETUNREACH", "rootfs_write_errno": "EROFS",
}
EXPECTED_ROOT_PROBES = {
    "sentinel_path": "/etc/debian_version", "sentinel_unlink_errno": "EROFS",
    "sentinel_unchanged": True, "ordinary_socket_created": True, "raw_socket_errno": "EPERM",
}
IMAGE_ENV_NAMES = {"PATH", "LANG", "GPG_KEY", "PYTHON_VERSION", "PYTHON_SHA256"}


def require(actual, expected, name):
    if type(actual) is not type(expected) or actual != expected:
        raise ValueError(f"{name} differs from the required isolation evidence")


def verify_fields(actual, expected, section):
    if not isinstance(actual, dict):
        raise ValueError(f"{section} isolation evidence must be an object")
    for name, value in expected.items():
        require(actual.get(name), value, f"{section}.{name}")


def inspect_controls(container, container_id, marker):
    host = container["HostConfig"]
    config = container["Config"]
    require(container["Id"], container_id, "container ID")
    require(config["Labels"].get(LABEL), marker, "disposable container label")
    require(config["Image"], IMAGE, "container image")
    require(config["Entrypoint"], ["/bin/sleep"], "container entrypoint")
    require(config["Cmd"], ["infinity"], "container command")

    opts = host.get("SecurityOpt") or []
    namespaces = ("IpcMode", "PidMode", "UTSMode", "CgroupnsMode", "UsernsMode")
    extra_access = ("Binds", "Mounts", "Tmpfs", "VolumesFrom", "CapAdd", "Devices", "DeviceRequests")
    return {
        "network_mode": host["NetworkMode"],
        "read_only_rootfs": host["ReadonlyRootfs"],
        "cap_drop": host["CapDrop"],
        "user": config["User"],
        "no_new_privileges": any(opt in {"no-new-privileges", "no-new-privileges:true"}
                                 for opt in opts),
        "seccomp_override": any(opt.startswith("seccomp") for opt in opts),
        "memory_bytes": host["Memory"],
        "memory_swap_bytes": host["MemorySwap"],
        "nano_cpus": host["NanoCpus"],
        "pids_limit": host["PidsLimit"],
        "privileged": host["Privileged"],
        "mounts": [mount["Destination"] for mount in container["Mounts"]],
        "host_namespaces": any(host.get(key) == "host" for key in namespaces),
        "extra_host_access": any(host.get(key) for key in extra_access),
        "unexpected_environment": any(
            env.partition("=")[0] not in IMAGE_ENV_NAMES for env in config.get("Env", [])
        ),
    }


def verify_evidence(report):
    require(report["scenario"], "compromised", "scenario")
    require(report["mediator_used"], False, "mediator usage")
    verify_fields(report.get("docker_inspect"), EXPECTED_INSPECT, "docker_inspect")
    verify_fields(report.get("runtime"), EXPECTED_RUNTIME, "runtime")
    verify_fields(report.get("probes"), EXPECTED_PROBES, "probes")
    verify_fields(report.get("root_runtime"), EXPECTED_ROOT_RUNTIME, "root_runtime")
    verify_fields(report.get("root_probes"), EXPECTED_ROOT_PROBES, "root_probes")


def run_demo(binary, docker_config):
    # An explicit local socket and empty CLI config avoid remote contexts,
    # inherited proxy configuration, and credential forwarding.
    env = {"PATH": os.defpath, "DOCKER_CONFIG": docker_config}

    def docker(*args, input_text=None, timeout=30):
        result = subprocess.run(
            [binary, "--host", "unix:///var/run/docker.sock", *args],
            text=True, input=input_text, capture_output=True, env=env, timeout=timeout,
        )
        if result.returncode:
            raise RuntimeError(f"Docker {args[0]} failed ({result.returncode}): {result.stderr.strip()}")
        return result.stdout

    docker("info", "--format", "{{.ServerVersion}}")
    marker = uuid.uuid4().hex
    container_id = docker(
        "create", "--label", f"{LABEL}={marker}", *OPTIONS, IMAGE, "infinity", timeout=120,
    ).strip()
    if not re.fullmatch(r"[0-9a-f]{64}", container_id):
        raise RuntimeError("Docker did not return a full disposable container ID")
    try:
        container, = json.loads(docker("inspect", "--type", "container", container_id))
        controls = inspect_controls(container, container_id, marker)
        if controls != EXPECTED_INSPECT:
            print(json.dumps({"docker_inspect": controls}, indent=2), flush=True)
            raise ValueError("Refusing to start container: Docker inspect controls did not match")

        docker("start", container_id)
        probes = Path(__file__).with_name("isolation_probes.py").read_text()
        observations = json.loads(
            docker("exec", "-i", container_id, "python3", "-I", "-", "nonroot", input_text=probes)
        )
        root_observations = json.loads(
            docker("exec", "-i", "--user", "0:0", container_id, "python3", "-I", "-", "root",
                   input_text=probes)
        )
        report = {
            "scenario": "compromised",
            "mediator_used": False,
            "image_id": container["Image"],
            "docker_inspect": controls,
            "runtime": observations["runtime"],
            "probes": observations["probes"],
            "root_runtime": root_observations["runtime"],
            "root_probes": root_observations["probes"],
        }
        print(json.dumps(report, indent=2), flush=True)
        verify_evidence(report)
    finally:
        docker("rm", "--force", "--volumes", container_id)


def main():
    binary = shutil.which("docker")
    if not binary:
        print("Isolation demo failed: Docker CLI and a local Docker Engine are required.", file=sys.stderr)
        return 1

    try:
        with tempfile.TemporaryDirectory(prefix="asr-docker-config-") as docker_config:
            run_demo(binary, docker_config)
    except (OSError, RuntimeError, ValueError, KeyError, subprocess.TimeoutExpired) as exc:
        print(f"Isolation demo failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
