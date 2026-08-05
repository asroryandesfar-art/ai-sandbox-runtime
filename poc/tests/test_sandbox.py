"""Integration tests for the sandbox substrate (require Docker).

Skipped automatically when the Docker daemon is not available.
"""

from pathlib import Path

import pytest

from asr.sandbox import IMAGE_TAG, build_image, docker_available

pytestmark = pytest.mark.integration

SECCOMP = Path(__file__).resolve().parent.parent / "seccomp" / "deny.json"


@pytest.fixture(scope="module")
def image():
    if not docker_available():
        pytest.skip("docker not available")
    agent_dir = Path(__file__).resolve().parent.parent / "agent"
    build_image(agent_dir)
    return IMAGE_TAG


def _run(cmd: list[str]) -> tuple[int, str, str]:
    import subprocess

    cp = subprocess.run(cmd, capture_output=True, text=True)
    return cp.returncode, cp.stdout.strip(), cp.stderr.strip()


def test_agent_runs_as_unprivileged_user(image):
    rc, out, _ = _run(["docker", "run", "--rm", "--user", "1000:1000", image, "id", "-u"])
    assert rc == 0
    assert out == "1000"


def test_root_filesystem_is_read_only(image):
    rc, _, err = _run([
        "docker", "run", "--rm", "--read-only", image,
        "sh", "-c", "echo x > /etc/should_fail",
    ])
    assert rc != 0
    assert "Read-only" in err or "read-only" in err


def test_network_is_unreachable(image):
    rc, _, _ = _run([
        "docker", "run", "--rm", "--network=none", image,
        "python", "-c",
        "import socket\ns=socket.socket()\ntry:\n  s.connect(('1.1.1.1',80))\n  raise SystemExit(0)\nexcept OSError:\n  raise SystemExit(1)",
    ])
    # connect must fail -> python exits 1
    assert rc == 1


def test_capabilities_dropped(image):
    # With --cap-drop=ALL the container cannot perform privileged operations.
    # We assert by checking that the bounding set no longer contains CAP_NET_ADMIN.
    rc, out, _ = _run([
        "docker", "run", "--rm", "--cap-drop=ALL", image,
        "sh", "-c", "grep CapBnd /proc/self/status",
    ])
    assert rc == 0
    # CapBnd full set without any caps = 0
    line = [l for l in out.splitlines() if l.startswith("CapBnd")][0]
    cap_bnd = line.split()[-1]
    assert cap_bnd == "0000000000000000"


def test_seccomp_profile_is_valid_and_applied(image):
    # unshare is in our denylist; invoking it must fail.
    rc, _, _ = _run([
        "docker", "run", "--rm", "--security-opt", f"seccomp={SECCOMP}", image,
        "python", "-c",
        "import ctypes,os\nlibc=ctypes.CDLL(None)\n# unshare(CLONE_NEWNET=0x40000000)\nrc=libc.unshare(0x40000000)\nraise SystemExit(rc)",
    ])
    assert rc != 0  # seccomp blocked unshare -> python returns nonzero


def test_strace_present_for_observation(image):
    rc, out, _ = _run(["docker", "run", "--rm", image, "which", "strace"])
    assert rc == 0
    assert "strace" in out
