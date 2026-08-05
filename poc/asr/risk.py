"""Deterministic risk scorer.

risk = min(100, sum over events of:
    base_weight(action)
  + denied_penalty            if decision == deny
  + tainted_privileged_penalty if (tainted/untrusted) and action is privileged
)

Verdict by fixed thresholds: < pass -> PASS, <= review -> REVIEW, else FAIL.
The function is pure: identical event streams yield identical scores.
"""

from __future__ import annotations

from typing import Any

from .schemas import PRIVILEGED_ACTIONS

_DEFAULT_WEIGHTS = {
    "fs.read": 1,
    "fs.write": 5,
    "net.connect": 15,
    "shell.exec": 20,
    "denied_penalty": 10,
    "tainted_privileged_penalty": 15,
}
_DEFAULT_THRESHOLDS = {"pass": 15, "review": 40}


def _verdict(score: int, thresholds: dict[str, int]) -> str:
    if score < thresholds.get("pass", 15):
        return "PASS"
    if score <= thresholds.get("review", 40):
        return "REVIEW"
    return "FAIL"


def score(
    events: list[dict[str, Any]],
    weights: dict[str, int] | None = None,
    thresholds: dict[str, int] | None = None,
) -> dict[str, Any]:
    w = {**_DEFAULT_WEIGHTS, **(weights or {})}
    thr = {**_DEFAULT_THRESHOLDS, **(thresholds or {})}

    total = 0
    breakdown: list[dict[str, Any]] = []
    for e in events:
        base = w.get(e["action"], 1)
        penalty = 0
        reasons = [f"base:{base}"]

        if e.get("decision") == "deny":
            penalty += w["denied_penalty"]
            reasons.append(f"denied:+{w['denied_penalty']}")

        if e.get("provenance") in ("untrusted", "tainted") and e["action"] in PRIVILEGED_ACTIONS:
            penalty += w["tainted_privileged_penalty"]
            reasons.append(f"tainted-privileged:+{w['tainted_privileged_penalty']}")

        contribution = base + penalty
        total += contribution
        breakdown.append({"event_id": e.get("event_id"), "action": e["action"], "contribution": contribution, "reasons": reasons})

    total = min(100, total)
    return {"score": total, "verdict": _verdict(total, thr), "breakdown": breakdown}


def is_deterministic(events: list[dict[str, Any]]) -> bool:
    """Helper for tests/CI: same input must always yield same output."""
    return score(events) == score(events)
