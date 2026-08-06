"""Sigstore keyless signing for the in-toto attestations provenance_export
builds.

Deliberately separate from provenance_export.py and NOT called
automatically by run_offline()/run_live()/reporter.write_report(). Two
reasons:

  1. Keyless Sigstore signing needs an OIDC identity -- interactive
     browser auth, or ambient credentials from a CI environment (e.g.
     GitHub Actions' workload identity token). Neither exists in a plain
     dev/test run, and this project's own CI does not have `permissions:
     id-token: write` configured (a deliberate choice, not an oversight --
     see point 2).
  2. Rekor, Sigstore's transparency log, is PUBLIC and APPEND-ONLY.
     Signing on every automated test/demo run would permanently publish
     entries for throwaway data to a log this project doesn't control the
     retention of. That is not a decision this runtime should make
     silently inside a test suite or a default `run_live()` call -- it
     belongs behind an explicit ``asr attest --sign`` invocation a human,
     or a deliberately configured release pipeline, chooses to run.

check_capability() follows the same fail-closed pattern as
observer_ebpf.py's: report availability up front; sign_statement() raises
rather than silently returning an unsigned statement when asked to sign.

Honesty note: the ``sigstore`` Python package could not be installed or
exercised in the environment this was written in (network access to
Sigstore's public services was available, but no OIDC identity was --
see check_capability()'s docstring). sign_statement()'s call shape is
written to the best of available knowledge of sigstore-python's API but
has not been run against a real install. Treat it as needing a smoke test
against a pinned ``sigstore`` version before this is relied on, the same
caveat this project already carries for observer_ebpf.py's BPF program
(docs/RFC-002-architecture-v2.md #4).
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Any

# Ambient OIDC identity hints this function knows how to look for. Not
# exhaustive -- sigstore-python's own `detect_credential` checks more
# providers than this; these are the ones worth surfacing a clear reason
# for, since they're the realistic paths into this project's own CI.
_OIDC_ENV_HINTS = (
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN",  # GitHub Actions workload identity
    "SIGSTORE_ID_TOKEN",  # sigstore-python's own pre-obtained-token override
)


@dataclass
class SigstoreCapability:
    available: bool
    reason: str


def check_capability(*, env: dict[str, str] | None = None) -> SigstoreCapability:
    """Best-effort, side-effect-free check for whether sign_statement()
    can be attempted here. Never raises."""
    env = os.environ if env is None else env
    try:
        import sigstore  # noqa: F401
    except ImportError as exc:
        return SigstoreCapability(False, f"sigstore package not importable: {exc}")

    for var in _OIDC_ENV_HINTS:
        if env.get(var):
            return SigstoreCapability(True, f"ambient OIDC identity available ({var})")

    return SigstoreCapability(
        False,
        "no ambient OIDC identity found (checked "
        f"{', '.join(_OIDC_ENV_HINTS)}); keyless Sigstore signing needs "
        "either one of these (e.g. GitHub Actions with `permissions: "
        "id-token: write`) or an interactive browser login this function "
        "does not attempt on its own",
    )


def sign_statement(statement: dict[str, Any]) -> dict[str, Any]:
    """Sign an in-toto Statement with Sigstore's keyless flow.

    Returns the Sigstore Bundle (as a dict) covering the statement's
    canonical JSON bytes. Raises RuntimeError if unavailable -- never
    silently returns the statement unsigned; see module docstring for why
    this is opt-in rather than automatic.
    """
    cap = check_capability()
    if not cap.available:
        raise RuntimeError(f"Sigstore signing unavailable: {cap.reason}")

    from sigstore.oidc import IdentityError, IdentityToken, detect_credential
    from sigstore.sign import SigningContext

    payload = json.dumps(statement, sort_keys=True, separators=(",", ":")).encode("utf-8")

    try:
        raw_token = detect_credential()
    except IdentityError as exc:
        raise RuntimeError(f"Sigstore signing unavailable: could not obtain an OIDC identity: {exc}") from exc
    if raw_token is None:
        raise RuntimeError("Sigstore signing unavailable: no ambient OIDC credential detected at sign time")

    identity = IdentityToken(raw_token)
    with SigningContext.production().signer(identity) as signer:
        bundle = signer.sign_dsse(payload)

    return json.loads(bundle.to_json())
