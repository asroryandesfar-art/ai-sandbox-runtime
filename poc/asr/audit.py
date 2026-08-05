"""Append-only, hash-chained audit log.

Each record is chained to the previous one by SHA-256 over the canonical
(canonical-JSON) representation of (seq, record, prev_hash). The genesis
record's prev_hash is a fixed anchor. Tampering with any record, its hash,
or the chain linkage is detectable by `verify()`.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

GENESIS: str = hashlib.sha256(b"ASR-POC-GENESIS").hexdigest()


def _hash(seq: int, record: dict[str, Any], prev_hash: str) -> str:
    payload = {"seq": seq, "record": record, "prev_hash": prev_hash}
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


class AuditLog:
    def __init__(self) -> None:
        self._records: list[dict[str, Any]] = []

    def append(self, record: dict[str, Any]) -> dict[str, Any]:
        seq = len(self._records)
        prev_hash = self._records[-1]["hash"] if self._records else GENESIS
        h = _hash(seq, record, prev_hash)
        entry = {"seq": seq, "record": record, "prev_hash": prev_hash, "hash": h}
        self._records.append(entry)
        return entry

    def verify(self) -> bool:
        prev = GENESIS
        for entry in self._records:
            expected = _hash(entry["seq"], entry["record"], entry["prev_hash"])
            if expected != entry["hash"]:
                return False
            if entry["prev_hash"] != prev:
                return False
            prev = entry["hash"]
        return True

    @property
    def records(self) -> list[dict[str, Any]]:
        return list(self._records)

    def to_jsonl(self) -> str:
        return "\n".join(json.dumps(e, sort_keys=True) for e in self._records) + "\n"
