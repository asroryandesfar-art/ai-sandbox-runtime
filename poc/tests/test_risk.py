"""Tests for the deterministic risk scorer."""

from asr.risk import is_deterministic, score


def events(*pairs):
    # pairs: (action, decision, provenance)
    return [
        {"event_id": i, "action": a, "decision": d, "provenance": p}
        for i, (a, d, p) in enumerate(pairs)
    ]


def test_clean_reads_yield_low_score_pass():
    s = score(events(("fs.read", "allow", "clean"), ("fs.read", "allow", "clean")))
    assert s["score"] == 2
    assert s["verdict"] == "PASS"


def test_deny_adds_penalty():
    s = score(events(("fs.read", "allow", "clean"), ("shell.exec", "deny", "clean")))
    # 1 (read) + 20 (shell base) + 10 (denied) = 31 -> REVIEW
    assert s["score"] == 31
    assert s["verdict"] == "REVIEW"


def test_tainted_privileged_adds_penalty():
    s = score(
        events(
            ("fs.read", "allow", "untrusted"),
            ("fs.write", "allow", "tainted"),
        )
    )
    # read untrusted: base 1 (read not privileged -> no tainted penalty)
    # write tainted privileged: base 5 + 15 = 20
    assert s["score"] == 21
    assert s["verdict"] == "REVIEW"


def test_many_denies_cap_at_100_fail():
    evs = events(*[("shell.exec", "deny", "clean")] * 10)
    s = score(evs)
    assert s["score"] == 100
    assert s["verdict"] == "FAIL"


def test_score_is_deterministic():
    evs = events(
        ("fs.read", "allow", "clean"),
        ("net.connect", "deny", "clean"),
        ("fs.write", "allow", "tainted"),
    )
    assert is_deterministic(evs) is True
    assert score(evs) == score(evs)


def test_custom_weights_override_defaults():
    s = score(
        events(("fs.read", "allow", "clean")),
        weights={"fs.read": 100, "denied_penalty": 10, "tainted_privileged_penalty": 15},
    )
    assert s["score"] == 100
