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


def test_unsafe_docker_configuration_never_starts_or_execs(monkeypatch, tmp_path):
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
                "Mounts": [{"Destination": "/var/run/docker.sock"}],
            }])
        else:
            output = ""
            if action == "rm":
                assert argv[-1] == container_id
        assert argv[:3] == ["docker", "--host", "unix:///var/run/docker.sock"]
        assert kwargs["env"]["DOCKER_CONFIG"] == str(tmp_path)
        return CompletedProcess(argv, 0, output, "")

    monkeypatch.setattr(demo.subprocess, "run", docker)
    with pytest.raises(ValueError, match="Refusing to start container"):
        demo.run_demo("docker", str(tmp_path))

    assert actions == ["info", "create", "inspect", "rm"]


@pytest.mark.parametrize("missing_probe", demo.EXPECTED_PROBES)
def test_incomplete_probe_evidence_fails(missing_probe):
    report = {
        "scenario": "compromised",
        "mediator_used": False,
        "docker_inspect": deepcopy(demo.EXPECTED_INSPECT),
        "runtime": deepcopy(demo.EXPECTED_RUNTIME),
        "probes": deepcopy(demo.EXPECTED_PROBES),
    }
    demo.verify_evidence(report)
    del report["probes"][missing_probe]

    with pytest.raises(ValueError, match=missing_probe):
        demo.verify_evidence(report)
