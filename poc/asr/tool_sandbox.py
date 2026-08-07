"""Tool sandbox: schema validation and content scanning in front of the
Mediator, for the MCP gateway's four tools.

docs/superpowers/specs/2026-08-06-tool-sandbox-design.md is the design.
This validates:
  - fs.write content-size (no oversized writes).
  - fs.write content scanning (no secrets leaked).
  - net.connect host:port shape.
  - shell.exec non-empty command.

Resource shape for fs.read/fs.write is intentionally left to the mediator/policy.

check() runs before mediator.handle() and mirrors Policy.allows()'s
(bool, reason) shape by convention. A False result means the caller
(asr/mcp_gateway.py's _call()) never constructs a ToolRequest or calls
the mediator at all.

fs.write content-scan hits specifically (not content-size) can instead be
escalated for human review -- see requires_escalation() and
docs/superpowers/specs/2026-08-08-mcp-human-approval-design.md.
"""

from __future__ import annotations

import re

MAX_CONTENT_BYTES = 1_000_000

_SECRET_PATTERNS = [
    ("aws-access-key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("private-key-header", re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("github-token", re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}")),
    ("slack-token", re.compile(r"xox[baprs]-[A-Za-z0-9-]+")),
]


def _validate_schema(action: str, resource: str, params: dict) -> tuple[bool, str]:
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


def requires_escalation(action: str, params: dict) -> bool:
    """True only for an fs.write whose content matched a secret pattern --
    the one check() failure this project routes to human review instead of
    an outright reject. Content-size, net.connect shape, and shell.exec
    non-empty violations always stay hard rejects: they aren't the kind of
    thing a human reviews case-by-case. Pure, synchronous, no I/O -- does
    not call check() itself; the caller (asr/mcp_gateway.py's _call())
    already has check()'s result and calls this only when it failed.
    """
    if action != "fs.write":
        return False
    content = params.get("content", "")
    size = len(content.encode("utf-8"))
    if size > MAX_CONTENT_BYTES:
        return False
    return any(pattern.search(content) for _, pattern in _SECRET_PATTERNS)


def check(action: str, resource: str, params: dict) -> tuple[bool, str]:
    """True + empty reason if the request may proceed to the Mediator;
    False + a specific reason otherwise. Pure, synchronous, no I/O."""
    ok, reason = _validate_schema(action, resource, params)
    if not ok:
        return ok, reason
    return _scan_content(action, params)
