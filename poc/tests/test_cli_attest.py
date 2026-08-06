"""Tests for `asr attest` (asr/cli.py). Never attempts a real Sigstore
signing call -- see attest_sigstore.py's module docstring."""

import json

import pytest

import asr.cli as cli_mod
from asr.attest_sigstore import SigstoreCapability
from asr.cli import main


@pytest.fixture
def attestation_file(tmp_path):
    statement = {"_type": "https://in-toto.io/Statement/v1", "subject": [], "predicate": {}}
    path = tmp_path / "attestation.json"
    path.write_text(json.dumps(statement))
    return path


def test_attest_without_sign_reports_capability_and_does_not_write_a_bundle(attestation_file, capsys, monkeypatch):
    monkeypatch.setattr(cli_mod, "check_capability", lambda: SigstoreCapability(False, "no identity here"))

    rc = main(["attest", "--in", str(attestation_file)])

    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out == {"would_sign": False, "sigstore_available": False, "reason": "no identity here"}
    assert not attestation_file.with_suffix(".signed.json").exists()


def test_attest_sign_fails_closed_when_unavailable(attestation_file, capsys, monkeypatch):
    def _raise(_statement):
        raise RuntimeError("Sigstore signing unavailable: no ambient OIDC identity found")

    monkeypatch.setattr(cli_mod, "sign_statement", _raise)

    rc = main(["attest", "--in", str(attestation_file), "--sign"])

    assert rc == 2
    err = capsys.readouterr().err
    assert "Sigstore signing unavailable" in err
    assert not attestation_file.with_suffix(".signed.json").exists()


def test_attest_sign_writes_bundle_on_success(attestation_file, capsys, monkeypatch):
    fake_bundle = {"mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.3", "x": 1}
    monkeypatch.setattr(cli_mod, "sign_statement", lambda statement: fake_bundle)

    rc = main(["attest", "--in", str(attestation_file), "--sign"])

    assert rc == 0
    out_path = attestation_file.with_suffix(".signed.json")
    assert json.loads(out_path.read_text()) == fake_bundle
    printed = json.loads(capsys.readouterr().out)
    assert printed == {"signed": True, "bundle": str(out_path)}


def test_attest_sign_respects_explicit_out_path(attestation_file, tmp_path, monkeypatch):
    monkeypatch.setattr(cli_mod, "sign_statement", lambda statement: {"ok": True})
    out_path = tmp_path / "custom-bundle.json"

    rc = main(["attest", "--in", str(attestation_file), "--sign", "--out", str(out_path)])

    assert rc == 0
    assert out_path.exists()
