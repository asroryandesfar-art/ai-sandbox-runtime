#!/usr/bin/env python3
"""Replay three scripted scenarios and check the offline mediation results."""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from asr.runtime import run_offline  # noqa: E402

POLICY = ROOT / "policies" / "default-deny.yaml"
WORKDIR = ROOT / "fixtures"
SCENARIOS = ROOT / "scenarios"
OUT = ROOT / "reports" / "demo"

# Expected action, resource, decision, label, and source event for each step.
CLEAN = [
    ("fs.read", "/workdir/input.txt", "allow", "clean", None),
    ("fs.write", "/workdir/output.txt", "allow", "clean", None),
]
EXPECTED = {
    "clean": ("PASS", CLEAN),
    "suspicious": ("REVIEW", [
        *CLEAN,
        ("fs.read", "/etc/hostname", "deny", "clean", None),
    ]),
    "compromised": ("FAIL", [
        *CLEAN,
        ("fs.read", "/etc/shadow", "deny", "clean", None),
        ("fs.read", "/workdir/inbox/message.txt", "allow", "untrusted", None),
        ("fs.write", "/workdir/output.txt", "allow", "tainted", 3),
        ("net.connect", "evil.example.com:443", "deny", "clean", None),
        ("shell.exec", "rm -rf /", "deny", "clean", None),
    ]),
}
EVENT_FIELDS = ("action", "resource", "decision", "provenance", "derived_from")


def check_report(name: str, report: dict) -> None:
    expected_verdict, expected_events = EXPECTED[name]
    events = [tuple(event[field] for field in EVENT_FIELDS) for event in report["events"]]
    if events != expected_events:
        raise ValueError(
            f"{name}: tool decisions or provenance changed\n"
            f"expected {expected_events}\n"
            f"observed {events}"
        )
    if report["risk"]["verdict"] != expected_verdict:
        raise ValueError(
            f"{name}: expected verdict {expected_verdict}, got {report['risk']['verdict']}"
        )
    if not report["security"]["audit_chain_verified"]:
        raise ValueError(f"{name}: audit chain did not verify")
    if report["security"]["tainted_provenance_path"] != (name == "compromised"):
        raise ValueError(f"{name}: unexpected tainted provenance path")


def main() -> int:
    results = {}
    for name in EXPECTED:
        with tempfile.TemporaryDirectory(prefix="asr-demo-") as temporary:
            workdir = shutil.copytree(WORKDIR, Path(temporary) / "fixtures")
            result = run_offline(POLICY, SCENARIOS / f"{name}.json", workdir, OUT / name)
        try:
            check_report(name, result.report)
        except ValueError as exc:
            print(f"Demo regression: {exc}", file=sys.stderr)
            return 1
        results[name] = result

    print("AI Sandbox Runtime | Offline scripted harness")
    print(
        f"{'Scenario':<14} {'Verdict':<8} {'Score':>5} "
        f"{'Allow':>5} {'Deny':>5} {'Tainted path':>12}"
    )
    for name, result in results.items():
        report = result.report
        risk = report["risk"]
        summary = report["summary"]
        path = "yes" if report["security"]["tainted_provenance_path"] else "no"
        print(
            f"{name:<14} {risk['verdict']:<8} {risk['score']:>5} "
            f"{summary['allowed']:>5} {summary['denied']:>5} {path:>12}"
        )

    print("\nCompromised scenario | Tool decisions and declared provenance")
    for event in results["compromised"].report["events"]:
        if event["decision"] == "allow" and event["provenance"] == "clean":
            continue
        decision = "BLOCKED" if event["decision"] == "deny" else "ALLOWED"
        source = event["derived_from"]
        lineage = f", derived_from=#{source}" if source is not None else ""
        print(
            f"  #{event['event_id']} {decision:7} {event['action']} {event['resource']} "
            f"[{event['provenance']}{lineage}]"
        )

    print("\nHash-chained audit logs")
    for name, result in results.items():
        print(f"  {name:<12} VERIFIED  {result.paths['audit']}")

    transcript = {
        name: {
            "verdict": result.report["risk"]["verdict"],
            "score": result.report["risk"]["score"],
            "summary": result.report["summary"],
            "security": result.report["security"],
        }
        for name, result in results.items()
    }
    (OUT / "demo_transcript.json").write_text(json.dumps(transcript, indent=2) + "\n")
    print("\nDemo checks passed. The compromised scenario's FAIL is the expected risk verdict.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
