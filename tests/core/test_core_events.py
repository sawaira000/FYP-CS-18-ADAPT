"""CanonicalEvent and Session: valid and invalid cases."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from conftest import assert_invalid
from pydantic import ValidationError

from adapt_core import SCHEMA_VERSION, CanonicalEvent, EventType, LogSource, Outcome, Session

# ----------------------------------------------------------------- CanonicalEvent: valid


def test_event_valid_minimal(event_data):
    ev = CanonicalEvent(**event_data)
    assert ev.event_type is EventType.KERBEROS_SERVICE_TICKET
    assert ev.source is LogSource.WINDOWS_SECURITY
    assert ev.outcome is Outcome.SUCCESS
    assert ev.schema_version == SCHEMA_VERSION
    assert ev.event_id is not None and ev.is_honeytoken is False


def test_event_timestamp_converted_to_utc(event_data):
    pkt = timezone(timedelta(hours=5))
    ev = CanonicalEvent(**{**event_data, "ts": datetime(2026, 12, 1, 15, 0, tzinfo=pkt)})
    assert ev.ts.utcoffset() == timedelta(0) and ev.ts.hour == 10


def test_event_json_round_trip(event_data):
    ev = CanonicalEvent(**event_data)
    again = CanonicalEvent.model_validate_json(ev.model_dump_json())
    assert again == ev
    assert json.loads(ev.model_dump_json())["event_type"] == "kerberos_service_ticket"


def test_event_ipv6_and_iso_string(event_data):
    ev = CanonicalEvent(**{**event_data, "ts": "2026-12-01T10:00:00Z", "src_ip": "fe80::1"})
    assert str(ev.src_ip) == "fe80::1"


def test_event_is_immutable(event_data):
    ev = CanonicalEvent(**event_data)
    with pytest.raises(ValidationError):
        ev.host = "OTHER"


def test_event_honeytoken_use_valid(event_data):
    ev = CanonicalEvent(**{**event_data, "event_type": "honeytoken_use", "is_honeytoken": True})
    assert ev.is_honeytoken


# ----------------------------------------------------------------- CanonicalEvent: invalid


@pytest.mark.parametrize("missing", ["ts", "source", "host", "event_type", "outcome"])
def test_event_missing_required(event_data, missing):
    data = dict(event_data)
    data.pop(missing)
    assert_invalid(CanonicalEvent, data, field=missing, contains="Field required")


def test_event_naive_timestamp_rejected(event_data):
    assert_invalid(CanonicalEvent, {**event_data, "ts": datetime(2026, 12, 1, 10, 0)}, field="ts", contains="timezone")


def test_event_unknown_field_rejected(event_data):
    assert_invalid(CanonicalEvent, {**event_data, "hostname": "DC01"}, field="hostname", contains="Extra inputs")


def test_event_bad_enum_rejected(event_data):
    assert_invalid(CanonicalEvent, {**event_data, "event_type": "kerberoast"}, field="event_type")
    assert_invalid(CanonicalEvent, {**event_data, "source": "syslog"}, field="source")


def test_event_bad_ip_rejected(event_data):
    assert_invalid(CanonicalEvent, {**event_data, "src_ip": "10.0.0.999"}, field="src_ip")


@pytest.mark.parametrize("port", [0, 70000])
def test_event_bad_port_rejected(event_data, port):
    assert_invalid(CanonicalEvent, {**event_data, "dst_port": port}, field="dst_port")


def test_event_oversized_fields_rejected(event_data):
    assert_invalid(CanonicalEvent, {**event_data, "command": "x" * 4097}, field="command")
    assert_invalid(CanonicalEvent, {**event_data, "host": ""}, field="host")
    assert_invalid(CanonicalEvent, {**event_data, "host": "   "}, field="host")


def test_event_attribute_limits(event_data):
    assert_invalid(CanonicalEvent, {**event_data, "attributes": {f"k{i}": i for i in range(33)}}, field="attributes")
    assert_invalid(CanonicalEvent, {**event_data, "attributes": {"bad key!": 1}}, field="attributes")
    assert_invalid(CanonicalEvent, {**event_data, "attributes": {"k": [1, 2]}}, field="attributes")


def test_event_honeytoken_use_requires_flag(event_data):
    assert_invalid(CanonicalEvent, {**event_data, "event_type": "honeytoken_use"}, contains="is_honeytoken")


def test_event_wrong_schema_version(event_data):
    assert_invalid(CanonicalEvent, {**event_data, "schema_version": "2.0"}, field="schema_version")


# ----------------------------------------------------------------- Session


def test_session_valid_and_dedup(t0):
    s = Session(
        attacker_key="10.10.0.50",
        src_ip="10.10.0.50",
        started_at=t0,
        last_seen=t0 + timedelta(minutes=5),
        hosts=["DC01", "FS-DECOY-01", "DC01"],
        event_count=12,
        current_phase="discovery",
        max_risk=0.4,
    )
    assert s.hosts == ["DC01", "FS-DECOY-01"]
    assert s.status.value == "active"


def test_session_mutable_but_validated(t0):
    s = Session(attacker_key="k", started_at=t0, last_seen=t0)
    s.event_count = 3
    s.last_seen = t0 + timedelta(seconds=10)
    with pytest.raises(ValidationError):
        s.max_risk = 1.5
    with pytest.raises(ValidationError):
        s.last_seen = t0 - timedelta(seconds=1)


def test_session_invalid(t0):
    base = {"attacker_key": "k", "started_at": t0, "last_seen": t0}
    assert_invalid(Session, {**base, "last_seen": t0 - timedelta(seconds=1)}, contains="last_seen")
    assert_invalid(Session, {**base, "event_count": -1}, field="event_count")
    assert_invalid(Session, {**base, "max_risk": 1.2}, field="max_risk")
    assert_invalid(Session, {**base, "status": "open"}, field="status")
    assert_invalid(Session, {**base, "current_phase": "exfiltration"}, field="current_phase")
    assert_invalid(Session, {"started_at": t0, "last_seen": t0}, field="attacker_key")
