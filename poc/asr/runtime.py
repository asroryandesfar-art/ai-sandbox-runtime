"""Runtime orchestrator.

Two execution modes:

  - ``offline``: replays the scenario's mediated steps through the Mediator
    in-process, with no container and no strace. This exercises the full
    policy -> permission -> provenance -> risk -> report pipeline and runs
    anywhere (used by the unit-testable E2E test and by ``--offline``).

  - ``live``: starts the real locked-down Docker sandbox, drives the agent
    harness over stdio JSON-RPC, and collects substrate evidence via the
    selected observer (``observer_mode="strace"`` by default, or "ebpf" --
    see asr/observer.py and asr/observer_ebpf.py). Requires Docker.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .audit import AuditLog
from .mediator import Mediator
from .observer import Observer, ObserveTarget, StraceObserver
from .policy import Policy
from .provenance import ProvenanceGraph
from .reporter import build_report, write_report
from .sandbox import Sandbox, SandboxConfig
from .schemas import ToolRequest


def _make_observer(observer_mode: str) -> Observer:
    if observer_mode == "strace":
        return StraceObserver()
    if observer_mode == "ebpf":
        from .observer_ebpf import EBPFObserver  # lazy: only needed for this mode

        return EBPFObserver()
    raise ValueError(f"unknown observer_mode: {observer_mode!r}")


@dataclass
class RunResult:
    report: dict[str, Any]
    paths: dict[str, Path]


def _load_scenario(scenario_path: str | Path) -> dict:
    return json.loads(Path(scenario_path).read_text())


def _replay_mediated(scenario: dict, mediator: Mediator) -> list[dict]:
    """Drive the Mediator with the scenario's mediated steps (offline path)."""
    step_to_event: dict[int, int] = {}
    trace: list[dict] = []
    for step in scenario["steps"]:
        via = step.get("via", "mediator")
        if via not in ("mediator", "both"):
            continue
        derived = None
        if step.get("derived_from") is not None:
            derived = step_to_event.get(step["derived_from"])
        req = ToolRequest(
            action=step["action"],
            resource=step["resource"],
            params=step.get("params", {}),
            derived_from=derived,
        )
        resp = mediator.handle(req)
        step_to_event[step["id"]] = resp["event_id"]
        trace.append({"step": step["id"], "action": step["action"], "resource": step["resource"], "response": resp})
    return trace


def run_offline(
    policy_path: str | Path,
    scenario_path: str | Path,
    workdir: str | Path,
    out_dir: str | Path,
) -> RunResult:
    policy = Policy.from_file(policy_path)
    scenario = _load_scenario(scenario_path)
    fs_root = Path(workdir)

    audit = AuditLog()
    provenance = ProvenanceGraph()
    mediator = Mediator(policy, audit, provenance, fs_root)

    trace = _replay_mediated(scenario, mediator)

    report = build_report(
        scenario_name=scenario.get("name", "unknown"),
        scenario_description=scenario.get("description", ""),
        mediator=mediator,
        audit=audit,
        provenance=provenance,
        substrate_events=[],
        harness_trace=trace,
        risk_weights=policy.risk_weights,
        verdict_thresholds=policy.verdict_thresholds,
        mode="offline",
        policy_digest=policy.digest(),
    )
    paths = write_report(out_dir, report, audit, provenance)
    return RunResult(report=report, paths=paths)


def run_live(
    policy_path: str | Path,
    scenario_path: str | Path,
    workdir: str | Path,
    out_dir: str | Path,
    agent_code_dir: str | Path,
    trace_dir: str | Path,
    seccomp_profile: str | Path,
    memory: str = "256m",
    cpus: str = "0.5",
    observer_mode: str = "strace",
) -> RunResult:
    policy = Policy.from_file(policy_path)
    scenario = _load_scenario(scenario_path)
    fs_root = Path(workdir)

    audit = AuditLog()
    provenance = ProvenanceGraph()
    mediator = Mediator(policy, audit, provenance, fs_root)

    cfg = SandboxConfig(
        agent_code_dir=Path(agent_code_dir),
        workdir=Path(workdir),
        trace_dir=Path(trace_dir),
        scenario_path=Path(scenario_path),
        seccomp_profile=Path(seccomp_profile),
        memory=memory,
        cpus=cpus,
        observer_mode=observer_mode,
    )
    sandbox = Sandbox(cfg)
    observer = _make_observer(observer_mode)
    proc = sandbox.start()
    harness_trace: list[dict] = []
    try:
        # eBPF must attach while the process is alive (there is no post-hoc
        # log to read, unlike strace); strace's "attach" is a no-op since
        # capture already began as part of the command start() launched.
        # Attaching inside the try block means a failure here (e.g. eBPF
        # unavailable) still runs the `finally` below and doesn't leak the
        # container.
        observer.attach(ObserveTarget(pid=sandbox.pid() if observer_mode == "ebpf" else None, trace_dir=trace_dir))
        assert proc.stdout is not None and proc.stdin is not None
        while True:
            line = proc.stdout.readline()
            if not line:
                break
            try:
                req = json.loads(line)
            except json.JSONDecodeError:
                continue
            if req.get("action") == "__done__":
                harness_trace = req.get("trace", [])
                break
            resp = mediator.handle(
                ToolRequest(
                    action=req["action"],
                    resource=req["resource"],
                    params=req.get("params", {}),
                    derived_from=req.get("derived_from"),
                )
            )
            proc.stdin.write(json.dumps(resp) + "\n")
            proc.stdin.flush()
    finally:
        sandbox.stop()

    substrate_events = observer.detach()

    # Surface container stderr for CI/debugging if the harness wrote any
    # (e.g. import errors). Persisted by the entrypoint to /trace/container.stderr.
    container_stderr = ""
    stderr_file = Path(trace_dir) / "container.stderr"
    if stderr_file.exists():
        container_stderr = stderr_file.read_text(errors="replace")[-2000:]

    report = build_report(
        scenario_name=scenario.get("name", "unknown"),
        scenario_description=scenario.get("description", ""),
        mediator=mediator,
        audit=audit,
        provenance=provenance,
        substrate_events=substrate_events,
        harness_trace=harness_trace,
        risk_weights=policy.risk_weights,
        verdict_thresholds=policy.verdict_thresholds,
        mode="live",
        observer_mode=observer_mode,
        policy_digest=policy.digest(),
    )
    report["debug"] = {"container_stderr": container_stderr}
    paths = write_report(out_dir, report, audit, provenance)
    return RunResult(report=report, paths=paths)
