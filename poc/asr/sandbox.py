"""Sandbox substrate: builds the agent image and runs a locked-down container.

Docker is used ONLY as the isolation substrate. The container is started with:
  --network=none            default-deny network (no route to anything)
  --read-only               immutable root filesystem
  --cap-drop=ALL            no Linux capabilities
  --security-opt            seccomp denylist + no-new-privileges
  --memory / --cpus         cgroup resource limits
  --user 1000:1000          unprivileged user
  --tmpfs /tmp              the only writable scratch (besides /trace)

The agent process is wrapped in `strace -ff -o /trace/...` so every syscall is
captured for the observer. The runtime communicates with the agent over the
container's stdin/stdout (JSON-RPC).
"""

from __future__ import annotations

import os
import shutil
import subprocess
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
        # resolves on sys.path. strace captures syscalls to /trace/trace.<pid>;
        # stderr is redirected into the mounted trace volume so failures are
        # debuggable without risking a pipe-buffer deadlock.
        args += [
            cfg.image,
            "sh", "-c",
            "strace -ff -q -o /trace/trace "
            "python -u -m agent.harness /app/scenario.json 2>/trace/container.stderr",
        ]
        return args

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
