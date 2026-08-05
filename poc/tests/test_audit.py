"""Tests for the append-only, hash-chained audit log."""

import hashlib
import json

from asr.audit import GENESIS, AuditLog


def _payload(seq, record, prev_hash):
    return {"seq": seq, "record": record, "prev_hash": prev_hash}


def _expected_hash(seq, record, prev_hash):
    return hashlib.sha256(
        json.dumps(_payload(seq, record, prev_hash), sort_keys=True).encode()
    ).hexdigest()


def test_genesis_is_stable():
    assert GENESIS == hashlib.sha256(b"ASR-POC-GENESIS").hexdigest()


def test_empty_log_verifies():
    log = AuditLog()
    assert log.verify() is True
    assert log.records == []


def test_append_chains_correctly():
    log = AuditLog()
    e0 = log.append({"action": "fs.read", "decision": "allow"})
    e1 = log.append({"action": "net.connect", "decision": "deny"})

    assert e0["seq"] == 0
    assert e0["prev_hash"] == GENESIS
    assert e0["hash"] == _expected_hash(0, e0["record"], GENESIS)

    assert e1["seq"] == 1
    assert e1["prev_hash"] == e0["hash"]
    assert e1["hash"] == _expected_hash(1, e1["record"], e0["hash"])

    assert log.verify() is True


def test_tampering_detected_record_changed():
    log = AuditLog()
    log.append({"action": "fs.read", "decision": "allow"})
    log.append({"action": "net.connect", "decision": "deny"})

    # Mutate a stored record (simulating log tampering)
    log._records[0]["record"]["decision"] = "allow-tampered"
    assert log.verify() is False


def test_tampering_detected_hash_changed():
    log = AuditLog()
    log.append({"action": "fs.read", "decision": "allow"})

    log._records[0]["hash"] = "0" * 64
    assert log.verify() is False


def test_tampering_detected_relink():
    log = AuditLog()
    log.append({"action": "fs.read", "decision": "allow"})
    log.append({"action": "fs.write", "decision": "allow"})

    # Cut-and-paste: try to relink the second record to genesis
    log._records[1]["prev_hash"] = GENESIS
    assert log.verify() is False


def test_jsonl_export_roundtrips():
    import io

    log = AuditLog()
    log.append({"action": "fs.read", "decision": "allow"})
    log.append({"action": "shell.exec", "decision": "deny"})

    text = log.to_jsonl()
    lines = [json.loads(l) for l in io.StringIO(text).read().splitlines()]
    assert len(lines) == 2
    assert {l["seq"] for l in lines} == {0, 1}
