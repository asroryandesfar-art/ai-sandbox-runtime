"""Default-deny policy loader and evaluator.

Rules are matched with shell-style globs (``*`` / ``**`` are treated
equivalently and match across ``/``). Precedence is:

    explicit-deny  >  explicit-allow  >  default

``Policy`` is this module's implementation of the ``PolicyDecisionPoint``
protocol (asr/pdp.py) -- structurally, no changes were needed for it to
satisfy that interface, since allows()/taint_of() already existed and
digest() was added alongside it. ``GlobPolicyDecisionPoint`` is an
explicit alias for the same class: the zero-dependency default PDP,
interchangeable with OPA/Cedar adapters added later behind the same
interface.
"""

from __future__ import annotations

import fnmatch
from pathlib import Path
from typing import Any

import yaml

from .provenance_export import digest as _canonical_digest


def _glob(pattern: str, value: str) -> bool:
    # Normalize ``**`` to ``*`` so the pattern is unambiguous under fnmatch.
    return fnmatch.fnmatchcase(value, pattern.replace("**", "*"))


class Policy:
    def __init__(self, data: dict[str, Any]):
        self.default: str = data.get("default", "deny")
        self.allow: list[dict[str, Any]] = data.get("allow", [])
        self.deny: list[dict[str, Any]] = data.get("deny", [])
        self.taint_sources: list[str] = data.get("taint_sources", [])
        self.risk_weights: dict[str, int] = data.get("risk_weights", {})
        self.verdict_thresholds: dict[str, int] = data.get(
            "verdict_thresholds", {"pass": 15, "review": 40}
        )

    @classmethod
    def from_file(cls, path: str | Path) -> Policy:
        with open(path, "r", encoding="utf-8") as f:
            return cls(yaml.safe_load(f) or {})

    def _match(self, rules: list[dict[str, Any]], action: str, resource: str):
        for rule in rules:
            if rule.get("action") != action:
                continue
            pattern = rule.get("resource")
            # A rule without a `resource` matches any resource for that action.
            if pattern is None or _glob(pattern, resource):
                return rule
        return None

    def allows(self, action: str, resource: str) -> tuple[bool, str]:
        if self._match(self.deny, action, resource):
            return False, "explicit-deny"
        if self._match(self.allow, action, resource):
            return True, "explicit-allow"
        if self.default == "allow":
            return True, "default-allow"
        return False, "default-deny"

    def taint_of(self, resource: str) -> str:
        for src in self.taint_sources:
            if _glob(src, resource):
                return "untrusted"
        return "clean"

    def digest(self) -> str:
        """Canonical digest of this policy's rules -- the "versioned"
        property asr/pdp.py's PolicyDecisionPoint requires. Threaded into
        a run's attestation (provenance_export.to_intoto_statement's
        policyDigest, via runtime.py) so a report is traceable to the
        exact policy that produced it."""
        snapshot = {
            "default": self.default,
            "allow": self.allow,
            "deny": self.deny,
            "taint_sources": self.taint_sources,
            "risk_weights": self.risk_weights,
            "verdict_thresholds": self.verdict_thresholds,
        }
        return _canonical_digest(snapshot)


# The PolicyDecisionPoint interface's name for this class -- see the
# module docstring and asr/pdp.py.
GlobPolicyDecisionPoint = Policy
