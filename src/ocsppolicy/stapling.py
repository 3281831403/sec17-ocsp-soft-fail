"""OCSP stapled response policy for a TLS terminator.

Stages run in order: policy compile, staple parse, responder authorisation,
freshness, status decision, verdict.  A stapled response is authenticated by
its responder before its status is trusted, and soft-fail only ever covers a
missing or unknown response, never a revocation that the responder did report.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid ocsp policy"
STAGES = ("policy", "staple", "responder", "fresh", "status", "verdict")
MODES = ("hard-fail", "soft-fail")
STATUSES = ("good", "revoked", "unknown")
RESPONDER = re.compile(r"^CN=[A-Za-z0-9][A-Za-z0-9.-]{1,62}$")
SERIAL = re.compile(r"^[0-9A-Fa-f]{8,40}$")
NONCE = re.compile(r"^[A-Za-z0-9-]{4,32}$")
STAPLE_KEYS = ("responder", "serial", "status", "this_update", "next_update", "nonce", "produced_at")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "revoked": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "revoked": False,
        "reason": reason,
    }


def _check(serial, responder, status, delegated, nonce):
    """Recompute a stable digest over the conclusion's identity fields."""
    payload = "{0}|{1}|{2}|{3}|{4}".format(serial, responder, status, delegated, nonce)
    return "ocsp_" + hashlib.sha256(payload.encode("ascii")).hexdigest()[:20]


def _conclusion(name, stage, stages, *, serial, responder, status, delegated, nonce, revoked, reason=None, mode=None):
    """Build a terminal conclusion with the fixed conclusion field set."""
    result = {
        "state": name,
        "stage": stage,
        "stages": list(stages),
        "revoked": revoked,
        "serial": serial,
        "responder": responder,
        "status": status,
        "delegated": delegated,
        "nonce": nonce,
        "check": _check(serial, responder, status, delegated, nonce),
    }
    if reason is not None:
        result["reason"] = reason
    if mode is not None:
        result["mode"] = mode
    return result


def _fallback(state, reason, *, serial, responder, status, delegated, nonce):
    return _conclusion(
        "fallback",
        state["stage"],
        state["stages"],
        serial=serial,
        responder=responder,
        status=status,
        delegated=delegated,
        nonce=nonce,
        revoked=False,
        reason=reason,
        mode=state["mode"],
    )


def profile():
    """Report stage order, modes and the freshness envelopes."""
    return {
        "stages": list(STAGES),
        "modes": list(MODES),
        "statuses": list(STATUSES),
        "age": [60, 86400],
        "skew": [0, 30],
    }


def compile_policy(document):
    """Compile the OCSP policy document."""
    if not isinstance(document, dict) or set(document) != {"ocsp"}:
        _fail()
    raw = _exact(
        document["ocsp"],
        ("mode", "max_age", "require_nonce", "require_staple", "trusted_responders", "clock_skew"),
    )
    mode = raw["mode"]
    if mode not in MODES:
        _fail()
    max_age = _int(raw["max_age"], 60, 86400)
    if not isinstance(raw["require_nonce"], bool) or not isinstance(raw["require_staple"], bool):
        _fail()
    responders = []
    for item in _items(raw["trusted_responders"], 1, 3):
        text = _text(item, 71)
        if RESPONDER.match(text) is None or text in responders:
            _fail()
        responders.append(text)
    skew = _int(raw["clock_skew"], 0, 30)
    return {
        "state": "parsed",
        "stage": "policy",
        "stages": list(STAGES[:1]),
        "mode": mode,
        "max_age": max_age,
        "require_nonce": raw["require_nonce"],
        "require_staple": raw["require_staple"],
        "trusted_responders": responders,
        "clock_skew": skew,
    }


def parse_staple(parsed, staple, request):
    """Parse the stapled response and bind it to the request nonce and serial."""
    if parsed.get("state") != "parsed":
        return parsed
    req = _exact(request, ("serial", "nonce"))
    declared = _text(req["serial"], 40, 8)
    if SERIAL.match(declared) is None:
        _fail()
    serial = declared.lower()
    request_nonce = None
    if req["nonce"] is not None:
        request_nonce = _text(req["nonce"], 32)
        if NONCE.match(request_nonce) is None:
            _fail()
    if staple is None:
        if parsed["mode"] == "hard-fail" or parsed["require_staple"]:
            return _skip("staple", "missing")
        return _fallback(
            {"stage": "staple", "stages": list(STAGES[:2]), "mode": parsed["mode"]},
            "missing",
            serial=serial,
            responder=None,
            status=None,
            delegated=False,
            nonce=request_nonce,
        )
    item = _exact(staple, STAPLE_KEYS)
    responder = _text(item["responder"], 71)
    if RESPONDER.match(responder) is None:
        _fail()
    stapled_serial = _text(item["serial"], 40, 8)
    if SERIAL.match(stapled_serial) is None:
        _fail()
    if stapled_serial.lower() != serial.lower():
        return _skip("staple", "serial")
    if item["status"] not in STATUSES:
        _fail()
    this_update = _int(item["this_update"], 0, 10 ** 9)
    next_update = _int(item["next_update"], 0, 10 ** 9)
    if next_update <= this_update:
        _fail()
    produced_at = _int(item["produced_at"], 0, 10 ** 9)
    response_nonce = None
    if item["nonce"] is not None:
        response_nonce = _text(item["nonce"], 32)
    if response_nonce is not None and response_nonce != request_nonce:
        return _skip("staple", "nonce")
    if parsed["require_nonce"] and response_nonce is None:
        return _skip("staple", "nonce")
    state = dict(parsed)
    state.update(
        {
            "state": "stapled",
            "stage": "staple",
            "stages": list(STAGES[:2]),
            "serial": serial,
            "staple": {
                "responder": responder,
                "status": item["status"],
                "this_update": this_update,
                "next_update": next_update,
                "produced_at": produced_at,
                "nonce": response_nonce,
            },
        }
    )
    return state


def authorize_responder(stapled, cert):
    """Authorise the responder as the certificate issuer or a delegated signer."""
    if stapled.get("state") != "stapled":
        return stapled
    item = _exact(cert, ("serial", "issuer"))
    issuer = _text(item["issuer"], 71)
    if RESPONDER.match(issuer) is None:
        _fail()
    responder = stapled["staple"]["responder"]
    if responder != issuer and responder not in stapled["trusted_responders"]:
        return _skip("responder", "unauthorized")
    state = dict(stapled)
    state.update(
        {
            "state": "authorized",
            "stage": "responder",
            "stages": list(STAGES[:3]),
            "issuer": issuer,
            "delegated": responder != issuer,
        }
    )
    return state


def check_fresh(authorized, now):
    """Check the response window, its age and the producer clock."""
    if authorized.get("state") != "authorized":
        return authorized
    stamp = _int(now, 0, 10 ** 9)
    item = authorized["staple"]
    skew = authorized["clock_skew"]
    if stamp < item["this_update"]:
        return _skip("fresh", "not_yet")
    if stamp >= item["next_update"]:
        return _skip("fresh", "stale")
    if stamp - item["this_update"] > authorized["max_age"]:
        return _skip("fresh", "stale")
    if not stamp - skew <= item["produced_at"] <= stamp + skew:
        return _skip("fresh", "future")
    state = dict(authorized)
    state.update({"state": "fresh", "stage": "fresh", "stages": list(STAGES[:4]), "now": stamp})
    return state


def _good(fresh):
    return _conclusion(
        "good",
        "verdict",
        STAGES,
        serial=fresh["serial"],
        responder=fresh["staple"]["responder"],
        status="good",
        delegated=fresh["delegated"],
        nonce=fresh["staple"]["nonce"],
        revoked=False,
    )


def judge_status(fresh):
    """Trust the status only after the responder was authorised and fresh."""
    if fresh.get("state") != "fresh":
        return fresh
    status = fresh["staple"]["status"]
    if status == "revoked":
        return _conclusion(
            "revoked",
            "verdict",
            STAGES,
            serial=fresh["serial"],
            responder=fresh["staple"]["responder"],
            status="revoked",
            delegated=fresh["delegated"],
            nonce=fresh["staple"]["nonce"],
            revoked=True,
            reason="revoked",
        )
    if status == "good":
        return _good(fresh)
    if fresh["mode"] == "hard-fail":
        return _skip("status", "unknown")
    return _fallback(
        {"stage": "status", "stages": list(STAGES[:5]), "mode": fresh["mode"]},
        "unknown",
        serial=fresh["serial"],
        responder=fresh["staple"]["responder"],
        status="unknown",
        delegated=fresh["delegated"],
        nonce=fresh["staple"]["nonce"],
    )


def run_ocsp(document, cert, request, staple, now):
    """Drive policy, staple, responder, freshness, status and verdict in order."""
    try:
        parsed = compile_policy(document)
        stamp = _int(now, 0, 10 ** 9)
    except (ValueError, TypeError):
        return _rejected("policy", "malformed_policy")
    try:
        stapled = parse_staple(parsed, staple, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("staple", "malformed_staple")
    if stapled["state"] != "stapled":
        return stapled
    try:
        authorized = authorize_responder(stapled, cert)
    except (ValueError, TypeError, KeyError):
        return _rejected("responder", "malformed_cert")
    if authorized["state"] != "authorized":
        return authorized
    try:
        fresh = check_fresh(authorized, stamp)
    except (ValueError, TypeError, KeyError):
        return _rejected("fresh", "malformed_window")
    if fresh["state"] != "fresh":
        return fresh
    try:
        return judge_status(fresh)
    except (ValueError, TypeError, KeyError):
        return _rejected("status", "malformed_status")