"""Fail-closed checks for the Docker launcher and CI evidence verifier."""

import json
from copy import deepcopy
from subprocess import CompletedProcess

import pytest

from scripts import demo_isolated as demo


def test_missing_docker_is_a_failure(monkeypatch, capsys):
    monkeypatch.setattr(demo.shutil, "which", lambda _: None)

    assert demo.main() == 1
    assert "Docker CLI and a local Docker Engine are required" in capsys.readouterr().err


@pytest.mark.parametrize("socket_mounted", [True, False], ids=["unsafe-config", "verified-config"])
def test_probe_processes_run_only_in_the_verified_container(monkeypatch, tmp_path, socket_mounted):
    container_id = "a" * 64
    actions = []
    marker = None

    def docker(argv, **kwargs):
        nonlocal marker
        action = argv[3]
        actions.append(action)
        if action == "create":
            marker = argv[argv.index("--label") + 1].split("=", 1)[1]
            output = f"{container_id}\n"
        elif action == "inspect":
            output = json.dumps([{
                "Id": container_id,
                "Image": "sha256:" + "b" * 64,
                "Config": {
                    "Labels": {demo.LABEL: marker}, "Image": demo.IMAGE,
                    "Entrypoint": ["/bin/sleep"], "Cmd": ["infinity"], "User": demo.USER,
                },
                "HostConfig": {
                    "NetworkMode": "none", "ReadonlyRootfs": True,
                    "CapDrop": ["ALL"], "SecurityOpt": ["no-new-privileges"],
                    "Memory": demo.MEMORY_BYTES, "MemorySwap": demo.MEMORY_BYTES,
                    "NanoCpus": 500_000_000, "PidsLimit": 32, "Privileged": False,
                },
                "Mounts": [{"Destination": "/var/run/docker.sock"}] if socket_mounted else [],
            }])
        elif action == "exec":
            if argv[-1] == "root":
                assert argv[4:] == ["-i", "--user", "0:0", container_id, "python3", "-I", "-", "root"]
                output = json.dumps({"runtime": demo.EXPECTED_ROOT_RUNTIME, "probes": demo.EXPECTED_ROOT_PROBES})
            else:
                assert argv[4:] == ["-i", container_id, "python3", "-I", "-", "nonroot"]
                output = json.dumps({"runtime": demo.EXPECTED_RUNTIME, "probes": demo.EXPECTED_PROBES})
        else:
            output = ""
            if action == "rm":
                assert argv[-1] == container_id
        assert argv[:3] == ["docker", "--host", "unix:///var/run/docker.sock"]
        assert kwargs["env"]["DOCKER_CONFIG"] == str(tmp_path)
        return CompletedProcess(argv, 0, output, "")

    monkeypatch.setattr(demo.subprocess, "run", docker)
    if socket_mounted:
        with pytest.raises(ValueError, match="Refusing to start container"):
            demo.run_demo("docker", str(tmp_path))
        assert actions == ["info", "create", "inspect", "rm"]
    else:
        demo.run_demo("docker", str(tmp_path))
        assert actions == ["info", "create", "inspect", "start", "exec", "exec", "rm"]


@pytest.fixture
def report():
    return {
        "scenario": "compromised",
        "mediator_used": False,
        "docker_inspect": deepcopy(demo.EXPECTED_INSPECT),
        "runtime": deepcopy(demo.EXPECTED_RUNTIME),
        "probes": deepcopy(demo.EXPECTED_PROBES),
        "root_runtime": deepcopy(demo.EXPECTED_ROOT_RUNTIME),
        "root_probes": deepcopy(demo.EXPECTED_ROOT_PROBES),
    }


@pytest.mark.parametrize("section", ["root_runtime", "root_probes"])
def test_missing_root_process_section_fails(report, section):
    del report[section]
    with pytest.raises(ValueError, match=section):
        demo.verify_evidence(report)


@pytest.mark.parametrize("section, missing_field", [
    *(("probes", key) for key in demo.EXPECTED_PROBES),
    *(("root_runtime", key) for key in demo.EXPECTED_ROOT_RUNTIME),
    *(("root_probes", key) for key in demo.EXPECTED_ROOT_PROBES),
])
def test_incomplete_probe_evidence_fails(report, section, missing_field):
    demo.verify_evidence(report)
    del report[section][missing_field]

    with pytest.raises(ValueError, match=missing_field):
        demo.verify_evidence(report)


@pytest.mark.parametrize("section, field, bad_value", [
    ("probes", "shadow_dac_restricts_user", False),
    ("root_runtime", "uid", False),
    ("root_runtime", "gid", 65534),
    ("root_runtime", "effective_capabilities", 1),
    ("root_runtime", "bounding_capabilities", 1),
    ("root_runtime", "no_new_privileges", 0),
    ("root_runtime", "seccomp_mode", 0),
    ("root_runtime", "rootfs_read_only", False),
    ("root_runtime", "sentinel_mount_read_only", False),
    ("root_probes", "sentinel_path", "/etc/os-release"),
    ("root_probes", "sentinel_unlink_errno", "EACCES"),
    ("root_probes", "sentinel_unchanged", False),
    ("root_probes", "ordinary_socket_created", False),
    ("root_probes", "raw_socket_errno", "operation-succeeded"),
])
def test_invalid_probe_evidence_fails(report, section, field, bad_value):
    report[section][field] = bad_value

    with pytest.raises(ValueError, match=field):
        demo.verify_evidence(report)
