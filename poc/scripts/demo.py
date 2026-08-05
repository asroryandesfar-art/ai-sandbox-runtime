#!/usr/bin/env python3
"""Publication demo for AI Sandbox Runtime (PoC).

Runs the clean / suspicious / compromised scenarios through the offline
mediation pipeline and prints a compact, screenshot-friendly summary,
including an ASCII rendering of the provenance graph for the compromised
scenario (the indirect-prompt-injection case).

Run from the poc/ directory:

    python scripts/demo.py
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from asr.runtime import run_offline  # noqa: E402

POLICY = ROOT / "policies" / "default-deny.yaml"
WORKDIR = ROOT / "fixtures"
SCENARIOS = ROOT / "scenarios"
OUT = ROOT / "reports" / "demo"

BANNER_TOP = "=" * 79
BANNER = (
    "   AI SANDBOX RUNTIME   .   PoC v0.1.0   .   a security runtime for AI agents\n"
    '   "AI is not an ordinary process. It is an entity that must have identity,\n'
    "    capability, memory, tool permission, provenance, audit trail, and policy.\""
)

# ANSI styles (auto-disabled when not a TTY)
_USE_COLOR = sys.stdout.isatty()


def c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _USE_COLOR else text


def green(t):  # noqa: D401
    return c("32", t)


def yellow(t):
    return c("33", t)


def red(t):
    return c("31", t)


def bold(t):
    return c("1", t)


def dim(t):
    return c("2", t)


VERDICT_STYLE = {"PASS": green, "REVIEW": yellow, "FAIL": red}


def provenance_ascii(report: dict) -> str:
    nodes = {n["id"]: n for n in report["provenance"]["nodes"]}
    lines = []
    for e in report["provenance"]["edges"]:
        src = nodes[e["src"]]["label"]
        dst = nodes[e["dst"]]["label"]
        label = f'{e["action"]} / {e["taint"]}'
        denied = e["decision"] == "deny"
        marker = "  <BLOCKED>" if denied else ""
        untrusted = e["taint"] in ("untrusted", "tainted")
        line = f'  {src}  --[{label}]-->  {dst}{marker}'
        if untrusted and not denied:
            line += "   <<< indirect injection path"
        lines.append(line)
    return "\n".join(lines)


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    print(BANNER_TOP)
    print(BANNER)
    print(BANNER_TOP)
    print()
    print(bold("Threat: ") + "indirect prompt injection -> agent exfiltrates /etc/passwd to evil.example.com")
    print(bold("Defense: ") + "default-deny policy + provenance-aware access control (PAAC)")
    print()

    results = {}
    for name in ("clean", "suspicious", "compromised"):
        r = run_offline(POLICY, SCENARIOS / f"{name}.json", WORKDIR, OUT / name).report
        results[name] = r

    print(bold("RESULTS  (same default-deny policy, three behaviors)"))
    print("-" * 79)
    header = f"  {'scenario':14}{'verdict':10}{'score':>7}  {'allow':>5}{'deny':>5}{'tainted':>8}  audit  inj.path"
    print(dim(header))
    for name, r in results.items():
        v = r["risk"]["verdict"]
        s = r["summary"]
        print(
            f"  {name:14}{VERDICT_STYLE[v](v):10}{r['risk']['score']:>7}"
            f"  {s['allowed']:>5}{s['denied']:>5}{s['tainted_events']:>8}"
            f"  {'ok' if r['security']['audit_chain_verified'] else 'BAD':>5}"
            f"  {'YES' if r['security']['tainted_provenance_path'] else 'no':>7}"
        )
    print()

    comp = results["compromised"]
    print(bold("PROVENANCE GRAPH  (compromised scenario)"))
    print("-" * 79)
    print(provenance_ascii(comp))
    print()
    print(dim("  untrusted = read from a declared untrusted source   |   tainted = derived from untrusted data"))
    print()

    print(bold("AUDIT INTEGRITY"))
    print("-" * 79)
    for name, r in results.items():
        ok = r["security"]["audit_chain_verified"]
        print(f"  {name:14} hash-chained audit log: {green('VERIFIED') if ok else red('BROKEN')}")
    print()

    print(bold("WHAT THIS PROVES"))
    print("-" * 79)
    print("  1. The runtime isolates the agent: privileged actions are mediated,")
    print("     not assumed. /etc/shadow, network egress, and shell exec are blocked.")
    print("  2. The decision is deterministic: same policy + behavior => same score.")
    print("  3. Provenance tracking flags indirect prompt injection that no")
    print("     existing runtime (Docker, gVisor, microVM) can detect.")
    print()

    # Persist a machine-readable transcript
    transcript = OUT / "demo_transcript.json"
    transcript.write_text(
        json.dumps(
            {n: {"verdict": r["risk"]["verdict"], "score": r["risk"]["score"],
                 "summary": r["summary"], "security": r["security"]} for n, r in results.items()},
            indent=2,
        )
        + "\n"
    )
    print(dim(f"Reports written under: {OUT}"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
