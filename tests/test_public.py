"""Public smoke tests for restricted ssh-agent keys."""

from __future__ import annotations

import pytest

from agentrestrict import (
    STAGES,
    check_confirm,
    check_destination,
    check_session,
    check_usage,
    confirm_ticket,
    parse_key,
    parse_request,
    sign_for,
)

KEY_ID = "0a1b"
SESSION = "ab" * 16
OTHER = "cd" * 16
SPEC = "id=0a1b|confirm=no|lifetime=300|dest=*.corp.example,build.internal|uses=sign+forward"
REQUEST = "key=0a1b|host=api.corp.example|user=alice|session=%s|purpose=sign" % SESSION


def key(session=SESSION, **over):
    base = dict(parse_key(SPEC), sessions=(session,))
    base.update(over)
    return base


def keys():
    return {KEY_ID: key()}


def test_key_records_are_canonical() -> None:
    record = parse_key(SPEC)
    assert record["id"] == KEY_ID
    assert record["confirm"] == "no"
    assert record["lifetime"] == 300
    assert record["dest"] == ("*.corp.example", "build.internal")
    assert record["uses"] == ("sign", "forward")
    for broken in (
        SPEC.replace("id=0a1b", "id=0A1B"),
        SPEC.replace("lifetime=300", "lifetime=0"),
        SPEC.replace("lifetime=300", "lifetime=86401"),
        SPEC.replace("lifetime=300", "lifetime=0300"),
        SPEC.replace("dest=*.corp.example,build.internal", "dest=*"),
        SPEC.replace("dest=*.corp.example,build.internal", "dest=api.*.corp.example"),
        SPEC.replace("dest=*.corp.example,build.internal", "dest=build.internal,build.internal"),
        SPEC.replace("uses=sign+forward", "uses=sign+sign"),
        SPEC.replace("uses=sign+forward", "uses=decrypt"),
        SPEC.replace("confirm=no", "confirm=maybe"),
    ):
        with pytest.raises(ValueError):
            parse_key(broken)


def test_requests_and_destinations_are_narrow() -> None:
    request = parse_request(REQUEST)
    assert request == {
        "key": KEY_ID,
        "host": "api.corp.example",
        "user": "alice",
        "session": SESSION,
        "purpose": "sign",
    }
    for broken in (
        REQUEST.replace("host=api.corp.example", "host=API.corp.example"),
        REQUEST.replace("user=alice", "user=Alice"),
        REQUEST.replace(SESSION, SESSION.upper()),
        REQUEST.replace("purpose=sign", "purpose=decrypt"),
        REQUEST.replace("key=0a1b|host", "host=api.corp.example|key=0a1b|host"),
        REQUEST + "|extra=1",
    ):
        with pytest.raises(ValueError):
            parse_request(broken)
    record = key()
    assert check_destination(record, "api.corp.example")["state"] == "ok"
    assert check_destination(record, "build.internal")["state"] == "ok"
    assert check_destination(record, "a.b.corp.example")["reason"] == "host_not_allowed"
    assert check_destination(record, "corp.example")["reason"] == "host_not_allowed"
    assert check_destination(record, "build.internal.evil")["reason"] == "host_not_allowed"


def test_purpose_and_session_are_both_required() -> None:
    record = key()
    assert check_usage(record, "sign")["state"] == "ok"
    assert check_usage(record, "forward")["state"] == "ok"
    assert check_usage(key(uses=("sign",)), "forward")["reason"] == "purpose_not_allowed"
    assert check_usage(key(uses=("sign",)), "decrypt")["reason"] == "malformed_purpose"
    assert check_session(record, SESSION)["state"] == "ok"
    assert check_session(record, OTHER)["reason"] == "unbound_session"
    assert check_session(key(sessions=()), SESSION)["reason"] == "unbound_session"
    assert check_session(record, "zz")["reason"] == "malformed_session"
    run = sign_for({KEY_ID: key(uses=("sign",))}, REQUEST.replace("purpose=sign", "purpose=forward"), "")
    assert run["stage"] == "usage"
    assert run["reason"] == "purpose_not_allowed"
    assert run["stages"] == ["parse", "key", "destination", "usage"]
    assert run["key"] == ""


def test_confirmation_tickets_are_exact() -> None:
    strict = key(confirm="yes")
    assert len(confirm_ticket(KEY_ID, SESSION)) == 16
    assert confirm_ticket(KEY_ID, SESSION) != confirm_ticket(KEY_ID, OTHER)
    assert check_confirm(strict, SESSION, confirm_ticket(KEY_ID, SESSION))["state"] == "ok"
    broken = "0" + confirm_ticket(KEY_ID, SESSION)[1:]
    assert check_confirm(strict, SESSION, broken)["reason"] == "confirm_required"
    assert check_confirm(strict, SESSION, "")["reason"] == "confirm_required"
    assert check_confirm(key(), SESSION, "")["state"] == "ok"
    assert check_confirm(key(), SESSION, "abcd")["reason"] == "unexpected_ticket"
    run = sign_for({KEY_ID: strict}, REQUEST, "")
    assert run["stage"] == "confirm"
    assert run["reason"] == "confirm_required"
    assert run["stages"] == ["parse", "key", "destination", "usage", "session", "confirm"]
    accepted = sign_for({KEY_ID: strict}, REQUEST, confirm_ticket(KEY_ID, SESSION))
    assert accepted["state"] == "accepted"


def test_signing_walks_every_stage() -> None:
    accepted = sign_for(keys(), REQUEST, "")
    assert accepted["state"] == "accepted"
    assert accepted["stage"] == "emit"
    assert accepted["stages"] == list(STAGES)
    assert accepted["key"] == KEY_ID
    assert accepted["host"] == "api.corp.example"
    assert accepted["purpose"] == "sign"
    assert accepted["user"] == "alice"
    assert sign_for(keys(), REQUEST, "") == accepted
    unknown = sign_for({"ffff": key()}, REQUEST, "")
    assert unknown["stage"] == "key"
    assert unknown["reason"] == "unknown_key"
    assert unknown["stages"] == ["parse", "key"]
    assert unknown["key"] == ""
    foreign = sign_for(keys(), REQUEST.replace("api.corp.example", "a.b.corp.example"), "")
    assert foreign["stage"] == "destination"
    assert foreign["stages"] == ["parse", "key", "destination"]
    stale = sign_for({KEY_ID: key(session=OTHER)}, REQUEST, "")
    assert stale["stage"] == "session"
    assert stale["reason"] == "unbound_session"
    assert stale["stages"] == ["parse", "key", "destination", "usage", "session"]