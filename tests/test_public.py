"""Public acceptance tests for OCSP stapling policy."""

from __future__ import annotations

import pytest

from ocsppolicy import (
    STAGES,
    authorize_responder,
    check_fresh,
    compile_policy,
    judge_status,
    parse_staple,
    profile,
    run_ocsp,
)


def policy(**over):
    raw = {
        "mode": "hard-fail",
        "max_age": 600,
        "require_nonce": True,
        "require_staple": True,
        "trusted_responders": ["CN=OCSPResponder"],
        "clock_skew": 5,
    }
    raw.update(over)
    return {"ocsp": raw}


def cert(**over):
    raw = {"serial": "0a1b2c3d", "issuer": "CN=LeafCA"}
    raw.update(over)
    return raw


def request(**over):
    raw = {"serial": "0a1b2c3d", "nonce": "n-0001"}
    raw.update(over)
    return raw


def staple(**over):
    raw = {
        "responder": "CN=OCSPResponder",
        "serial": "0a1b2c3d",
        "status": "good",
        "this_update": 1900,
        "next_update": 8000,
        "nonce": "n-0001",
        "produced_at": 2000,
    }
    raw.update(over)
    return raw


def test_good_response_is_accepted_with_full_pipeline():
    state = run_ocsp(policy(), cert(), request(), staple(), 2000)
    assert state["state"] == "good" and state["stages"] == list(STAGES)
    assert state["serial"] == "0a1b2c3d" and state["status"] == "good"
    assert state["delegated"] is True
    stale = run_ocsp(policy(), cert(), request(), staple(next_update=2500), 2500)
    assert stale["state"] == "skipped" and stale["reason"] == "stale"


def test_soft_fail_never_covers_a_reported_revocation():
    state = run_ocsp(policy(mode="soft-fail"), cert(), request(), staple(status="revoked"), 2000)
    assert state["state"] == "revoked" and state["revoked"] is True
    hard = run_ocsp(policy(), cert(), request(), staple(status="revoked"), 2000)
    assert hard["state"] == "revoked"


def test_unknown_status_follows_the_mode():
    hard = run_ocsp(policy(), cert(), request(), staple(status="unknown"), 2000)
    assert hard["state"] == "skipped" and hard["reason"] == "unknown"
    soft = run_ocsp(policy(mode="soft-fail"), cert(), request(), staple(status="unknown"), 2000)
    assert soft["state"] == "fallback"


def test_responder_may_be_the_issuer_or_a_delegated_signer():
    signed = run_ocsp(policy(), cert(), request(), staple(responder="CN=LeafCA"), 2000)
    assert signed["state"] == "good" and signed["delegated"] is False
    rogue = run_ocsp(policy(), cert(), request(), staple(responder="CN=RogueResponder"), 2000)
    assert rogue["state"] == "skipped" and rogue["reason"] == "unauthorized"


def test_freshness_covers_window_age_and_producer_clock():
    future = run_ocsp(policy(), cert(), request(), staple(produced_at=2010), 2000)
    assert future["state"] == "skipped" and future["reason"] == "future"
    old = run_ocsp(policy(), cert(), request(), staple(produced_at=1990), 2000)
    assert old["state"] == "skipped" and old["reason"] == "future"
    aged = run_ocsp(policy(), cert(), request(), staple(this_update=1000), 2000)
    assert aged["state"] == "skipped" and aged["reason"] == "stale"
    with pytest.raises(ValueError):
        compile_policy(policy(mode="sometimes"))