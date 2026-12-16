"""Shared fixtures and helpers for adapt_core tests."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

import pytest
from pydantic import ValidationError

REPO_ROOT = Path(__file__).resolve().parents[2]
T0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)


def assert_invalid(
    model: type, data: dict[str, Any], field: Optional[str] = None, contains: Optional[str] = None
) -> ValidationError:
    """Assert that ``model(**data)`` fails, the error names ``field`` and/or mentions ``contains``."""
    with pytest.raises(ValidationError) as info:
        model.model_validate(data)
    err = info.value
    if field is not None:
        locs = [".".join(str(p) for p in e["loc"]) for e in err.errors()]
        assert any(field in loc for loc in locs), f"expected error on {field!r}, got {locs}: {err}"
    if contains is not None:
        assert contains in str(err), f"expected {contains!r} in error message: {err}"
    return err


@pytest.fixture
def t0() -> datetime:
    return T0


@pytest.fixture
def sid() -> uuid.UUID:
    return uuid.UUID("11111111-1111-4111-8111-111111111111")


@pytest.fixture
def event_data() -> dict[str, Any]:
    return {
        "ts": T0,
        "source": "windows_security",
        "host": "DC01",
        "event_type": "kerberos_service_ticket",
        "outcome": "success",
        "src_ip": "10.10.0.50",
        "account": "CORP\\j.khan",
        "native_event_id": "4769",
        "resource": "svc_sql_backup",
        "attributes": {"ticket_encryption": "0x17"},
    }


@pytest.fixture
def lgbm_result() -> dict[str, Any]:
    """Shape of LightGBM_Module/predict.py::ADAPTPredictor.predict_events output."""
    return {
        "attack_phase": 2,
        "attack_phase_name": "credential_access",
        "confidence": 0.6123,
        "risk_score": 0.7512,
        "risk_level": "HIGH",
        "probabilities": {
            "discovery": 0.1,
            "credential_access": 0.6123,
            "lateral_movement": 0.2,
            "post_exploitation": 0.0877,
        },
        "event_count": 5,
        "behaviour": {"kerberos_tgs": 2},
        "ppo_observation": [0.2] * 12,
    }


@pytest.fixture
def window(t0: datetime) -> tuple[datetime, datetime]:
    return t0, t0 + timedelta(seconds=60)
