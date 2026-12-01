"""Sandbox substrate: builds the agent image and runs a locked-down container.

Docker is used ONLY as the isolation substrate. The container is started with:
  --network=none            default-deny network (no route to anything)
  --read-only               immutable root filesystem
  --cap-drop=ALL            no Linux capabilities
  --security-opt            seccomp denylist + no-new-privileges
  --memory / --cpus         cgroup resource limits
  --user 1000:1000          unprivileged user
  --tmpfs /tmp              the only writable scratch (besides /trace)

Two observer modes select how the agent's syscalls are captured, matching
the two Observer implementations in asr/observer.py / asr/observer_ebpf.py:

  - ``observer_mode="strace"`` (default): the agent process is wrapped in
    `strace -ff -o /trace/...` inside the container, so every syscall is
    captured for StraceObserver to parse after the container exits.
  - ``observer_mode="ebpf"``: the agent runs bare (no strace wrapper) --
    capture happens from the host via EBPFObserver, attached after
    start() using pid(). Use seccomp/deny-ebpf.json with this mode; it
    denies ptrace, which the agent no longer needs to be traceable.

The runtime communicates with the agent over the container's stdin/stdout
(JSON-RPC) regardless of observer mode.

``Sandbox`` is this module's implementation of the ``IsolationBackend``
protocol (asr/isolation.py) -- structurally, no changes were needed for it
to satisfy that interface, since start()/pid()/stop() already existed.
``DockerBackend`` is an explicit alias for the same class, matching the
name docs/RFC-002-architecture-v2.md #5 uses for it: the `Lite`-tier
implementation, not a trust boundary, interchangeable with `Strong`
(gVisor) and `Max` (microVM) backends added later behind the same
interface.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

IMAGE_TAG = "asr-agent:0.1"
AGENT_USER = "1000:1000"


def docker_available() -> bool:
    return shutil.which("docker") is not None


def _run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def build_image(agent_dir: str | Path, tag: str = IMAGE_TAG) -> None:
    """Build the agent image (idempotent: Docker caches layers)."""
    agent_dir = str(agent_dir)
    cp = _run(["docker", "build", "-t", tag, agent_dir])
    if cp.returncode != 0:
        raise RuntimeError(f"docker build failed:\n{cp.stderr}")


@dataclass
class SandboxConfig:
    agent_code_dir: Path       # host path mounted at /app/agent (ro)
    workdir: Path              # host path mounted at /workdir (ro) — agent inputs
    trace_dir: Path            # host path mounted at /trace (rw) — strace output
    scenario_path: Path        # host path mounted at /app/scenario.json (ro)
    memory: str = "256m"
    cpus: str = "0.5"
    seccomp_profile: Path | None = None
    image: str = IMAGE_TAG
    extra_args: list[str] = field(default_factory=list)
    observer_mode: str = "strace"  # "strace" | "ebpf" -- see module docstring


class Sandbox:
    """Owns the lifecycle of a single agent container."""

    def __init__(self, cfg: SandboxConfig) -> None:
        self.cfg = cfg
        self.proc: subprocess.Popen | None = None
        self.name = f"asr-agent-{abs(hash(str(cfg.scenario_path))) % 100000}"

    def _run_args(self) -> list[str]:
        cfg = self.cfg
        args = [
            "docker", "run", "-i", "--rm",
            "--name", self.name,
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt", "no-new-privileges",
            "--security-opt", f"seccomp={cfg.seccomp_profile}",
            "--user", AGENT_USER,
            "--memory", cfg.memory,
            "--cpus", cfg.cpus,
            "-e", "PYTHONDONTWRITEBYTECODE=1",
            "--tmpfs", "/tmp:rw,size=8m,mode=1777",
            "-v", f"{cfg.agent_code_dir}:/app/agent:ro",
            "-v", f"{cfg.workdir}:/workdir:ro",
            "-v", f"{cfg.trace_dir}:/trace:rw",
            "-v", f"{cfg.scenario_path}:/app/scenario.json:ro",
        ]
        args.extend(cfg.extra_args)
        # Run the harness as a module from WORKDIR /app so the `agent` package
        # resolves on sys.path. stderr is redirected into the mounted trace
        # volume so failures are debuggable without risking a pipe-buffer
        # deadlock, regardless of observer mode.
        harness_cmd = "python -u -m agent.harness /app/scenario.json 2>/trace/container.stderr"
        if cfg.observer_mode == "strace":
            # strace captures syscalls to /trace/trace.<pid> for
            # StraceObserver to parse after the container exits.
            harness_cmd = f"strace -ff -q -o /trace/trace {harness_cmd}"
        elif cfg.observer_mode != "ebpf":
            raise ValueError(f"unknown observer_mode: {cfg.observer_mode!r}")
        # observer_mode="ebpf": no in-container wrapper -- EBPFObserver
        # attaches from the host after start(), scoped to this container's
        # cgroup (see Sandbox.pid() and observer_ebpf.cgroup_id_for_pid()).
        args += [cfg.image, "sh", "-c", harness_cmd]
        return args

    def pid(self) -> int:
        """Host-visible root PID of the running container's init process.

        Used by observer_mode="ebpf" to resolve the container's cgroup
        (see observer_ebpf.cgroup_id_for_pid). Only meaningful after
        start() and before stop().
        """
        if self.proc is None:
            raise RuntimeError("container has not been started")
        command = ["docker", "inspect", "--format", "{{.State.Pid}}", self.name]
        deadline = time.monotonic() + 5.0
        while True:
            # Popen can return before Docker has registered or started the container.
            result = _run(command, timeout=max(0.1, deadline - time.monotonic()))
            if result.returncode == 0:
                pid = int(result.stdout.strip())
                if pid > 0:
                    return pid
            if self.proc.poll() is not None or time.monotonic() >= deadline:
                detail = result.stderr.strip() or f"Docker reported PID {result.stdout.strip()}"
                raise RuntimeError(f"container {self.name} did not start: {detail}")
            time.sleep(0.05)

    def start(self) -> subprocess.Popen:
        # The container runs as an unprivileged uid (1000); the bind-mounted
        # trace dir is owned by the host user, so we must make it world-writable
        # for strace to write /trace/trace.<pid> and the stderr redirect target.
        self.cfg.trace_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.cfg.trace_dir, 0o777)
        except OSError:
            pass  # best-effort; the host may not permit chmod

        self.proc = subprocess.Popen(
            self._run_args(),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,  # line buffered
        )
        return self.proc

    def stop(self, timeout: float = 5.0) -> int:
        if self.proc is None:
            return 0
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        return self.proc.returncode if self.proc.returncode is not None else 0


# The IsolationBackend interface's name for this class -- see the module
# docstring and asr/isolation.py.
DockerBackend = Sandbox
