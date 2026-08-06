"""Unit tests for Sigstore signing's capability detection and error paths.

Never attempts a real signing call (no network, no OIDC identity assumed
available) -- see attest_sigstore.py's module docstring for why real
signing is opt-in and wasn't exercised in the environment this was
written in.
"""

from __future__ import annotations

import sys
import types

import pytest

from asr.attest_sigstore import SigstoreCapability, check_capability, sign_statement


def test_capability_unavailable_when_sigstore_not_importable(monkeypatch):
    monkeypatch.setitem(sys.modules, "sigstore", None)
    cap = check_capability(env={})
    assert cap.available is False
    assert "sigstore" in cap.reason


def test_capability_unavailable_with_no_ambient_identity(monkeypatch):
    monkeypatch.setitem(sys.modules, "sigstore", types.ModuleType("sigstore"))
    cap = check_capability(env={})
    assert cap.available is False
    assert "OIDC" in cap.reason


def test_capability_available_via_github_actions_token(monkeypatch):
    monkeypatch.setitem(sys.modules, "sigstore", types.ModuleType("sigstore"))
    cap = check_capability(env={"ACTIONS_ID_TOKEN_REQUEST_TOKEN": "x"})
    assert cap.available is True
    assert "ACTIONS_ID_TOKEN_REQUEST_TOKEN" in cap.reason


def test_capability_available_via_sigstore_id_token_override(monkeypatch):
    monkeypatch.setitem(sys.modules, "sigstore", types.ModuleType("sigstore"))
    cap = check_capability(env={"SIGSTORE_ID_TOKEN": "x"})
    assert cap.available is True
    assert "SIGSTORE_ID_TOKEN" in cap.reason


def test_sign_statement_raises_when_capability_unavailable(monkeypatch):
    import asr.attest_sigstore as mod

    monkeypatch.setattr(mod, "check_capability", lambda: SigstoreCapability(False, "no identity here"))
    with pytest.raises(RuntimeError, match="no identity here"):
        sign_statement({"_type": "x"})
