"""Tool sandbox: schema validation and content scanning in front of the
Mediator, for the MCP gateway's four tools.

docs/superpowers/specs/2026-08-06-tool-sandbox-design.md is the design.
Two independent problems this closes, without touching mediator.py or
permission.py:

  1. A resource shaped like a path-traversal attempt
     (/workdir/../../etc/passwd) passes the /workdir/ prefix check policy
     rules match against, gets allowed by policy, and only then hits
     mediator._resolve()'s traversal guard -- which raises an uncaught
     SecurityError. The write/read never happens (real damage is
     prevented), but the failure surfaces as a generic isError from
     FastMCP's automatic exception handling instead of a clean, audited
     decision. Note: check() only validates the resource *shape* (does it
     start with /workdir/); mediator._resolve() is still what actually
     blocks a traversal attempt like /workdir/../../etc/passwd, since
     that string does start with /workdir/. The two are complementary,
     not duplicates.
  2. Nothing inspects fs.write's content for secrets before it's written.

check() runs before mediator.handle() and mirrors Policy.allows()'s
(bool, reason) shape by convention. A False result means the caller
(asr/mcp_gateway.py's _call()) never constructs a ToolRequest or calls
the mediator at all.
"""

from __future__ import annotations

import re

from .mediator import WORKDIR_PREFIX

MAX_CONTENT_BYTES = 1_000_000

_SECRET_PATTERNS = [
    ("aws-access-key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("private-key-header", re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("github-token", re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}")),
    ("slack-token", re.compile(r"xox[baprs]-[A-Za-z0-9-]+")),
]


def _validate_schema(action: str, resource: str, params: dict) -> tuple[bool, str]:
    if action in ("fs.read", "fs.write") and not resource.startswith(WORKDIR_PREFIX):
        return False, f"invalid-resource: must be under {WORKDIR_PREFIX}/"

    if action == "fs.write":
        content = params.get("content", "")
        size = len(content.encode("utf-8"))
        if size > MAX_CONTENT_BYTES:
            return False, f"content-too-large: {size} bytes > {MAX_CONTENT_BYTES} limit"

    if action == "net.connect":
        if ":" not in resource:
            return False, 'invalid-resource: must be "host:port"'
        host, port = resource.rsplit(":", 1)
        if not host or not port.isdigit():
            return False, 'invalid-resource: must be "host:port"'

    if action == "shell.exec" and not resource.strip():
        return False, "invalid-resource: command must not be empty"

    return True, ""


def _scan_content(action: str, params: dict) -> tuple[bool, str]:
    if action != "fs.write":
        return True, ""
    content = params.get("content", "")
    for name, pattern in _SECRET_PATTERNS:
        if pattern.search(content):
            return False, f"content-scan: possible secret ({name})"
    return True, ""


def check(action: str, resource: str, params: dict) -> tuple[bool, str]:
    """True + empty reason if the request may proceed to the Mediator;
    False + a specific reason otherwise. Pure, synchronous, no I/O."""
    ok, reason = _validate_schema(action, resource, params)
    if not ok:
        return ok, reason
    return _scan_content(action, params)
