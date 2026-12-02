"""Default-deny policy loader and evaluator.

Rules are matched with shell-style globs (``*`` / ``**`` are treated
equivalently and match across ``/``). Precedence is:

    explicit-deny  >  explicit-allow  >  deny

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
from .schemas import Action

_ACTIONS = tuple(action.value for action in Action)
_FIELDS = {"version", "default", "allow", "deny", "taint_sources", "risk_weights", "verdict_thresholds"}


class PolicyError(ValueError):
    """The policy cannot be loaded safely."""


class _PolicyLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        if not isinstance(node, yaml.MappingNode):
            return super().construct_mapping(node, deep=deep)
        keys = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in keys:
                raise PolicyError("policy YAML contains a duplicate or non-string mapping key")
            keys.add(key)
        return super().construct_mapping(node, deep=deep)


def _rules(data: dict[str, Any], field: str) -> list[dict[str, Any]]:
    rules = data.get(field, [])
    if not isinstance(rules, list):
        raise PolicyError(f"policy '{field}' must be a list of rules")
    for index, rule in enumerate(rules):
        location = f"policy '{field}' rule {index + 1}"
        if not isinstance(rule, dict) or rule.keys() - {"action", "resource", "provenance"}:
            raise PolicyError(f"{location} must contain only action, resource, and optional provenance")
        if rule.get("action") not in _ACTIONS:
            raise PolicyError(f"{location} must name a registered tool action")
        if field == "allow" or "resource" in rule:
            resource = rule.get("resource")
            if not isinstance(resource, str) or not resource.strip():
                raise PolicyError(f"{location} requires an explicit, non-empty resource pattern")
        if "provenance" in rule and rule["provenance"] not in ("clean", "untrusted", "tainted"):
            raise PolicyError(f"{location} has an invalid provenance label")
    return [rule.copy() for rule in rules]


def _number_map(data: dict[str, Any], field: str, default: dict[str, int]) -> dict[str, int]:
    values = data.get(field, default)
    if not isinstance(values, dict) or any(
        not isinstance(key, str) or type(value) is not int or value < 0
        for key, value in values.items()
    ):
        raise PolicyError(f"policy '{field}' must map strings to non-negative integers")
    return values.copy()


def _glob(pattern: str, value: str) -> bool:
    # Normalize ``**`` to ``*`` so the pattern is unambiguous under fnmatch.
    return fnmatch.fnmatchcase(value, pattern.replace("**", "*"))


class Policy:
    def __init__(self, data: dict[str, Any]):
        if not isinstance(data, dict) or data.keys() - _FIELDS:
            raise PolicyError("policy must be a mapping of supported fields")
        if data.get("default", "deny") != "deny":
            raise PolicyError("policy default must be 'deny'; default: allow is unsupported")
        if type(data.get("version", 1)) is not int or data.get("version", 1) != 1:
            raise PolicyError("policy version must be 1")
        sources = data.get("taint_sources", [])
        if not isinstance(sources, list) or any(
            not isinstance(source, str) or not source.strip() for source in sources
        ):
            raise PolicyError("policy 'taint_sources' must be a list of non-empty patterns")

        self.default = "deny"
        self.allow = _rules(data, "allow")
        self.deny = _rules(data, "deny")
        self.taint_sources = sources.copy()
        self.risk_weights = _number_map(data, "risk_weights", {})
        self.verdict_thresholds = _number_map(data, "verdict_thresholds", {"pass": 15, "review": 40})

    @classmethod
    def from_file(cls, path: str | Path) -> Policy:
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = yaml.load(f, Loader=_PolicyLoader)
        except (UnicodeError, yaml.YAMLError) as exc:
            raise PolicyError("invalid policy YAML") from exc
        except OSError as exc:
            raise PolicyError(f"cannot read policy: {exc.strerror}") from exc
        return cls({} if data is None else data)

    def _match(self, rules: list[dict[str, Any]], action: str, resource: str):
        for rule in rules:
            if rule.get("action") != action:
                continue
            pattern = rule.get("resource")
            # A deny without a resource matches any resource for that action.
            if pattern is None or _glob(pattern, resource):
                return rule
        return None

    def allows(self, action: str, resource: str) -> tuple[bool, str]:
        if action not in _ACTIONS or not isinstance(resource, str) or not resource.strip():
            return False, "default-deny"
        if self._match(self.deny, action, resource):
            return False, "explicit-deny"
        if self._match(self.allow, action, resource):
            return True, "explicit-allow"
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
