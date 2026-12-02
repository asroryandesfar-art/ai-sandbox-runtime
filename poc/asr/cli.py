"""Command-line interface: `asr run`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .attest_sigstore import check_capability, sign_statement
from .policy import Policy, PolicyError
from .runtime import run_live, run_offline
from .sandbox import docker_available


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="asr", description="AI Sandbox Runtime (PoC)")
    sub = p.add_subparsers(dest="cmd", required=True)

    run = sub.add_parser("run", help="Run a scenario in the sandbox and emit a security report")
    run.add_argument("--policy", required=True, help="Path to policy YAML")
    run.add_argument("--scenario", required=True, help="Path to scenario JSON")
    run.add_argument("--workdir", required=True, help="Host path mapped to /workdir (agent inputs)")
    run.add_argument("--out", default="reports", help="Output directory for reports")
    run.add_argument("--offline", action="store_true", help="Run mediation in-process without Docker")
    run.add_argument("--agent-code", default=None, help="Host path of agent/ (live mode)")
    run.add_argument("--trace-dir", default=None, help="Host path for strace output (live mode)")
    run.add_argument("--seccomp", default=None, help="seccomp profile JSON (live mode)")
    run.add_argument("--memory", default="256m")
    run.add_argument("--cpus", default="0.5")
    run.add_argument(
        "--observer",
        choices=["strace", "ebpf"],
        default="strace",
        help="substrate observer for live mode (default: strace; "
        "ebpf requires host BPF privilege, see docs/RFC-002-architecture-v2.md #4)",
    )

    attest = sub.add_parser(
        "attest",
        help="Sign an in-toto attestation.json (from `asr run`) with Sigstore -- opt-in, not run automatically",
    )
    attest.add_argument("--in", dest="in_path", required=True, help="Path to an unsigned attestation.json")
    attest.add_argument("--out", default=None, help="Output path for the signed bundle (default: <in>.signed.json)")
    attest.add_argument(
        "--sign",
        action="store_true",
        help="Actually sign with Sigstore (requires an ambient OIDC identity). "
        "Without this flag, only reports whether signing would be possible here.",
    )

    mcp_cmd = sub.add_parser(
        "mcp",
        help="Run the Runtime as an MCP server (stdio) -- every fs.read/fs.write/"
        "net.connect/shell.exec call from a connected MCP client is mediated "
        "by the same policy/PAAC/audit/provenance pipeline as `asr run`",
    )
    mcp_cmd.add_argument("--policy", required=True, help="Path to policy YAML")
    mcp_cmd.add_argument("--workdir", required=True, help="Host path mapped to /workdir/... resource paths")
    mcp_cmd.add_argument("--out", default="reports", help="Output directory for reports (rewritten after every tool call)")
    mcp_cmd.add_argument(
        "--sticky-taint",
        action="store_true",
        help="propagate taint across a session automatically: once an untrusted "
        "file is read, later actions without an explicit derived_from are treated "
        "as tainted (default off; for real MCP clients that don't thread derived_from)",
    )
    mcp_cmd.add_argument(
        "--approval-timeout",
        type=float,
        default=300.0,
        dest="approval_timeout",
        help="seconds to wait for `asr approve` to resolve a tool_sandbox secret-scan "
        "escalation before denying it (default: 300; fail closed on timeout)",
    )

    approve_cmd = sub.add_parser(
        "approve",
        help="Resolve a pending MCP tool-sandbox escalation, or list pending ones "
        "(see `asr mcp --approval-timeout`)",
    )
    approve_cmd.add_argument("--out", required=True, help="Same --out directory the running `asr mcp` server uses")
    approve_cmd.add_argument("id", nargs="?", default=None, type=int, help="Pending item id (the audit seq number)")
    approve_cmd.add_argument("--decision", choices=["allow", "deny"], default=None, help="Resolve the given id with this decision")
    approve_cmd.add_argument("--reason", default=None, help="Optional reason recorded with the decision")
    approve_cmd.add_argument("--approver", default=None, help="Optional approver name/id recorded with the decision")
    approve_cmd.add_argument("--list", action="store_true", help="List pending items instead of resolving one")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        return _dispatch(args)
    except PolicyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def _dispatch(args: argparse.Namespace) -> int:
    if args.cmd == "run":
        if args.offline:
            result = run_offline(args.policy, args.scenario, args.workdir, args.out)
        else:
            if not docker_available():
                print("error: Docker is required for live mode. Use --offline for the in-process demo.", file=sys.stderr)
                return 2
            root = Path(__file__).resolve().parent.parent
            default_seccomp = "deny-ebpf.json" if args.observer == "ebpf" else "deny.json"
            result = run_live(
                policy_path=args.policy,
                scenario_path=args.scenario,
                workdir=args.workdir,
                out_dir=args.out,
                agent_code_dir=args.agent_code or (root / "agent"),
                trace_dir=args.trace_dir or (root / "reports" / "trace"),
                seccomp_profile=args.seccomp or (root / "seccomp" / default_seccomp),
                memory=args.memory,
                cpus=args.cpus,
                observer_mode=args.observer,
            )

        r = result.report
        print(json.dumps({
            "scenario": r["scenario"],
            "mode": r["mode"],
            "observer_mode": r.get("observer_mode"),
            "policy_digest": r.get("policy_digest"),
            "verdict": r["risk"]["verdict"],
            "risk_score": r["risk"]["score"],
            "allowed": r["summary"]["allowed"],
            "denied": r["summary"]["denied"],
            "tainted_events": r["summary"]["tainted_events"],
            "audit_verified": r["security"]["audit_chain_verified"],
            "tainted_provenance_path": r["security"]["tainted_provenance_path"],
            "report": str(result.paths["security"]),
        }, indent=2))
        return 0

    if args.cmd == "attest":
        statement = json.loads(Path(args.in_path).read_text())
        if not args.sign:
            cap = check_capability()
            print(json.dumps({"would_sign": False, "sigstore_available": cap.available, "reason": cap.reason}, indent=2))
            return 0
        try:
            bundle = sign_statement(statement)
        except RuntimeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        out_path = Path(args.out) if args.out else Path(args.in_path).with_suffix(".signed.json")
        out_path.write_text(json.dumps(bundle, indent=2, sort_keys=True) + "\n")
        print(json.dumps({"signed": True, "bundle": str(out_path)}, indent=2))
        return 0

    if args.cmd == "mcp":
        policy = Policy.from_file(args.policy)
        from .mcp_gateway import build_server

        server = build_server(
            policy,
            args.workdir,
            args.out,
            sticky_taint=args.sticky_taint,
            approval_timeout_seconds=args.approval_timeout,
        )
        server.run(transport="stdio")
        return 0

    if args.cmd == "approve":
        pending_dir = Path(args.out) / "pending"

        if args.list:
            items = []
            if pending_dir.exists():
                for pending_file in sorted(pending_dir.glob("*.json")):
                    if pending_file.name.endswith(".decision.json"):
                        continue
                    decision_file = pending_dir / f"{pending_file.stem}.decision.json"
                    if decision_file.exists():
                        continue
                    items.append(json.loads(pending_file.read_text()))
            print(json.dumps(items, indent=2))
            return 0

        if args.id is None or args.decision is None:
            print("error: provide an id and --decision, or use --list", file=sys.stderr)
            return 2

        pending_dir.mkdir(parents=True, exist_ok=True)
        decision_file = pending_dir / f"{args.id}.decision.json"
        decision_file.write_text(
            json.dumps({"decision": args.decision, "approver": args.approver, "reason": args.reason}, indent=2)
        )
        print(json.dumps({"resolved": True, "id": args.id, "decision": args.decision}, indent=2))
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
