"""Default-deny policy loader and evaluator.

Rules are matched with shell-style globs (``*`` / ``**`` are treated
equivalently and match across ``/``). Precedence is:

    explicit-deny  >  explicit-allow  >  default
"""

from __future__ import annotations

import fnmatch
from pathlib import Path
from typing import Any

import yaml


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
    def from_file(cls, path: str | Path) -> "Policy":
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
