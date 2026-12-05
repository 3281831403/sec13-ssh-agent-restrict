"""Restricted ssh-agent keys with destination and session constraints.

A key record names its identifier, whether the caller must confirm each use, its
lifetime, the destinations it may be used for and the purposes it allows.  A
request names the key, the destination host, the requesting user, the session
and the purpose, in that order.  Destinations are either exact host names or one
leading wildcard label such as the star followed by a dot and a suffix; the star
covers exactly one label and nothing else.  A request may only use a key that
exists, that lists the destination, that allows the purpose, that is bound to
the session and, when confirmation is required, that arrives with the ticket
computed from the key identifier and the session.  The walk is parse, key,
destination, usage, session, confirm and emit; a refusal records the stages it
reached and clears the key, host and purpose it would have published.
"""

from __future__ import annotations

import hashlib
import hmac
import re

ERROR = "invalid agent request"
STAGES = ("parse", "key", "destination", "usage", "session", "confirm", "emit")
PURPOSES = ("sign", "forward")
HOST_PATTERN = re.compile(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*")
USER_PATTERN = re.compile(r"[a-z][a-z0-9_-]{0,31}")
KEY_PATTERN = re.compile(r"[0-9a-f]{4}")
SESSION_PATTERN = re.compile(r"[0-9a-f]{32}")
COUNT_PATTERN = re.compile(r"0|[1-9][0-9]*")
MAX_LIFETIME = 86400
MAX_DESTINATIONS = 8


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _count(value, maximum):
    text = _text(value, 20)
    if not COUNT_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    number = int(text)
    if number > maximum:
        raise ValueError(ERROR)
    return number


def parse_key(spec):
    """Decode one key record with its fixed field order."""
    body = _text(spec, 512)
    parts = body.split("|")
    if len(parts) != 5:
        raise ValueError(ERROR)
    named = {}
    for part in parts:
        name, _, value = part.partition("=")
        if name in named or name not in ("id", "confirm", "lifetime", "dest", "uses"):
            raise ValueError(ERROR)
        named[name] = value
    if tuple(named) != ("id", "confirm", "lifetime", "dest", "uses"):
        raise ValueError(ERROR)
    key_id = _text(named["id"], 4)
    if not KEY_PATTERN.fullmatch(key_id):
        raise ValueError(ERROR)
    if named["confirm"] not in ("yes", "no"):
        raise ValueError(ERROR)
    lifetime = _count(named["lifetime"], MAX_LIFETIME)
    if lifetime < 1:
        raise ValueError(ERROR)
    destinations = tuple(named["dest"].split(","))
    if not 1 <= len(destinations) <= MAX_DESTINATIONS:
        raise ValueError(ERROR)
    for item in destinations:
        if item.startswith("*."):
            suffix = item[2:]
            if not suffix or not HOST_PATTERN.fullmatch(suffix):
                raise ValueError(ERROR)
        elif not HOST_PATTERN.fullmatch(item):
            raise ValueError(ERROR)
    if len(set(destinations)) != len(destinations):
        raise ValueError(ERROR)
    uses = tuple(named["uses"].split("+"))
    if not uses or len(set(uses)) != len(uses):
        raise ValueError(ERROR)
    if any(item not in PURPOSES for item in uses):
        raise ValueError(ERROR)
    return {
        "id": key_id,
        "confirm": named["confirm"],
        "lifetime": lifetime,
        "dest": destinations,
        "uses": uses,
    }


def parse_request(text):
    """Decode one agent request with its fixed field order."""
    body = _text(text, 256)
    parts = body.split("|")
    if len(parts) != 5:
        raise ValueError(ERROR)
    named = {}
    for part in parts:
        name, _, value = part.partition("=")
        if name in named or name not in ("key", "host", "user", "session", "purpose"):
            raise ValueError(ERROR)
        named[name] = value
    if tuple(named) != ("key", "host", "user", "session", "purpose"):
        raise ValueError(ERROR)
    key_id = _text(named["key"], 4)
    if not KEY_PATTERN.fullmatch(key_id):
        raise ValueError(ERROR)
    host = _text(named["host"], 253)
    if not HOST_PATTERN.fullmatch(host):
        raise ValueError(ERROR)
    user = _text(named["user"], 32)
    if not USER_PATTERN.fullmatch(user):
        raise ValueError(ERROR)
    session = _text(named["session"], 32)
    if not SESSION_PATTERN.fullmatch(session):
        raise ValueError(ERROR)
    if named["purpose"] not in PURPOSES:
        raise ValueError(ERROR)
    return {
        "key": key_id,
        "host": host,
        "user": user,
        "session": session,
        "purpose": named["purpose"],
    }


def check_destination(key, host):
    """Match the host against the key destinations exactly or by one label."""
    result = {"state": "rejected", "reason": ""}
    if not isinstance(key, dict) or not isinstance(host, str):
        result["reason"] = "malformed_key"
        return result
    if not HOST_PATTERN.fullmatch(host):
        result["reason"] = "malformed_host"
        return result
    for pattern in key.get("dest") or ():
        if pattern == host:
            result["state"] = "ok"
            return result
        if pattern.startswith("*."):
            suffix = pattern[2:]
            head, dot, tail = host.partition(".")
            if dot and tail == suffix:
                result["state"] = "ok"
                return result
    result["reason"] = "host_not_allowed"
    return result


def check_usage(key, purpose):
    """Require the purpose to be declared by the key."""
    result = {"state": "rejected", "reason": ""}
    if not isinstance(key, dict) or purpose not in PURPOSES:
        result["reason"] = "malformed_purpose"
        return result
    if purpose not in (key.get("uses") or ()):
        result["reason"] = "purpose_not_allowed"
        return result
    result["state"] = "ok"
    return result


def check_session(key, session):
    """Require the key to be bound to the session."""
    result = {"state": "rejected", "reason": ""}
    if not isinstance(key, dict) or not isinstance(session, str):
        result["reason"] = "malformed_key"
        return result
    if not SESSION_PATTERN.fullmatch(session):
        result["reason"] = "malformed_session"
        return result
    if session not in tuple(key.get("sessions") or ()):
        result["reason"] = "unbound_session"
        return result
    result["state"] = "ok"
    return result


def confirm_ticket(key_id, session):
    """Compute the ticket a confirming caller has to present."""
    return hmac.new(
        str(key_id).encode("utf-8"), str(session).encode("utf-8"), hashlib.sha256
    ).hexdigest()[:16]


def check_confirm(key, session, ticket):
    """Apply the confirmation policy of the key."""
    result = {"state": "rejected", "reason": ""}
    if not isinstance(key, dict) or not isinstance(ticket, str):
        result["reason"] = "malformed_ticket"
        return result
    if key.get("confirm") != "yes":
        if ticket:
            result["reason"] = "unexpected_ticket"
            return result
        result["state"] = "ok"
        return result
    if ticket != confirm_ticket(key["id"], session):
        result["reason"] = "confirm_required"
        return result
    result["state"] = "ok"
    return result


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    result["key"] = ""
    result["host"] = ""
    result["purpose"] = ""
    return result


def sign_for(keys, text, ticket):
    """Walk parse, key, destination, usage, session, confirm and emit."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "key": "",
        "host": "",
        "purpose": "",
        "user": "",
    }
    try:
        request = parse_request(text)
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_request")
    key = keys.get(request["key"]) if isinstance(keys, dict) else None
    if not isinstance(key, dict):
        return _reject(result, "key", "unknown_key")
    allowed = check_destination(key, request["host"])
    if allowed["state"] != "ok":
        return _reject(result, "destination", allowed["reason"])
    usable = check_usage(key, request["purpose"])
    if usable["state"] != "ok":
        return _reject(result, "usage", usable["reason"])
    bound = check_session(key, request["session"])
    if bound["state"] != "ok":
        return _reject(result, "session", bound["reason"])
    confirmed = check_confirm(key, request["session"], ticket)
    if confirmed["state"] != "ok":
        return _reject(result, "confirm", confirmed["reason"])
    result.update(
        state="accepted",
        stage="emit",
        stages=list(STAGES),
        key=request["key"],
        host=request["host"],
        purpose=request["purpose"],
        user=request["user"],
    )
    return result