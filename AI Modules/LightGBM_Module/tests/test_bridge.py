"""LightGBM -> PPO bridge: canonical conversion, per-session totals, named policy."""

import sys
from pathlib import Path

import pytest

MODULE_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(MODULE_ROOT))

import bridge  # noqa: E402

from adapt_core.integrity import IntegrityError  # noqa: E402

pytestmark = pytest.mark.skipif(not (MODULE_ROOT / "models" / "lgbm_adapt.pkl").exists(), reason="no LightGBM model")


class FakePolicy:
    model_version = "fake"

    def __init__(self):
        self.seen = []

    def decide(self, observation):
        self.seen.append(observation)
        return {"action_id": 0, "action_name": "maintain_deception", "policy_probability": 1.0}


def test_to_canonical_marks_decoys_and_honeytokens():
    events = bridge.to_canonical(bridge.demo_events(), {"FS-DECOY-01"}, {"svc_sql_backup"})
    assert [e.event_type.value for e in events] == [
        "process_start", "kerberos_service_ticket", "kerberos_service_ticket", "auth_success", "share_access"]
    assert [bool(e.decoy_id) for e in events] == [False, False, False, True, True]
    assert events[3].is_honeytoken and not events[0].is_honeytoken


def test_broken_record_is_skipped_not_fatal():
    good = bridge.demo_events()[3]
    assert len(bridge.to_canonical([good, {**good, "IpAddress": "not-an-ip"}])) == 1


def test_sessions_keep_separate_totals():
    policy = FakePolicy()
    b = bridge.ADAPTBridge(ppo_policy=policy, decoy_hosts={"fs-decoy-01"})
    events = bridge.demo_events()
    first = b.run(events, session_id="a", monitoring_level=1)["ppo_observation"]
    second = b.run(events, session_id="a", monitoring_level=1)["ppo_observation"]
    other = b.run(events, session_id="b", monitoring_level=1)
    assert second[4] > first[4]                         # decoy contacts add up in a session
    assert other["ppo_observation"] == first            # and never leak into another one
    assert "ppo_observation" not in other["lgbm"]       # one observation, no misleading second
    b.end_session("a")
    assert b.run(events, session_id="a", monitoring_level=1)["ppo_observation"] == first


def test_missing_policy_degrades_but_failed_check_does_not(monkeypatch):
    def missing():
        raise FileNotFoundError("no active run")

    def tampered():
        raise IntegrityError("hash mismatch")

    monkeypatch.setattr(bridge, "load_active_policy", missing)
    result = bridge.ADAPTBridge().run(bridge.demo_events(), session_id="a")
    assert result["ppo"] is None and result["alert"]
    monkeypatch.setattr(bridge, "load_active_policy", tampered)
    with pytest.raises(IntegrityError):
        bridge.ADAPTBridge()
