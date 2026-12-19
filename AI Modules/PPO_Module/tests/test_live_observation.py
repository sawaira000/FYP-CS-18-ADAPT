"""The live adapter must produce the simulator's values for the same story."""

from datetime import datetime, timedelta, timezone

import numpy as np
import pytest
from environment.live_observation import ControllerState, LiveSessionObserver
from environment.observation_builder import OBSERVATION_FEATURES, build_observation

from adapt_core.events import CanonicalEvent

T0 = datetime(2026, 12, 19, 10, 0, tzinfo=timezone.utc)


def event(second, kind, host, outcome="success", **extra):
    return CanonicalEvent(ts=T0 + timedelta(seconds=second), source="samba_ad", host=host,
                          event_type=kind, outcome=outcome, **extra)


def value(vector, name):
    return float(vector[OBSERVATION_FEATURES.index(name)])


def test_same_story_gives_the_simulator_vector():
    """Turn: scan a decoy, fail one login, log in, open a planted document."""
    observer = LiveSessionObserver(total_nodes=14)
    decoy = {"decoy_id": "adapt_decoy_0"}
    live = observer.observe([
        event(0, "network_connection", "fs01", **decoy),
        event(5, "auth_failure", "fs01", "failure", account="bob", **decoy),
        event(9, "auth_success", "fs01", account="svc_backup", **decoy),
        event(12, "file_access", "fs01", account="svc_backup", resource="salaries.xlsx", **decoy),
    ], ControllerState(previous_action=5, exposed_decoys=1, monitoring_level=1))
    simulator = build_observation(
        turn_action_count=4, turn_successful_actions=3, turn_new_nodes=1, turn_new_credentials=1,
        episode_lateral_moves=1, episode_decoy_interactions=4, episode_information_gain=3,
        episode_detection=True, previous_action=5, owned_nodes=2, total_nodes=14, exposed_decoys=1,
        decoy_pool_size=4, monitoring_level=1, max_monitoring_level=3, last_action_success=True)
    np.testing.assert_allclose(live, simulator)


def test_totals_accumulate_and_turn_values_reset():
    observer = LiveSessionObserver(total_nodes=14)
    state = ControllerState(exposed_decoys=1, monitoring_level=1)
    observer.observe([event(0, "auth_success", "ws1", account="bob", decoy_id="d1")], state)
    quiet = observer.observe([], state)
    for name in ("attacker_activity", "discovery_activity", "credential_access"):
        assert value(quiet, name) == 0.0
    assert value(quiet, "lateral_movement") == pytest.approx(1 / 6)
    assert value(quiet, "decoy_interaction") == pytest.approx(0.1)
    assert value(quiet, "detection") == 1.0


def test_unmonitored_contact_is_not_a_detection():
    observer = LiveSessionObserver(total_nodes=14)
    vector = observer.observe([event(0, "share_access", "fs1", decoy_id="d1")], ControllerState())
    assert value(vector, "decoy_interaction") > 0 and value(vector, "detection") == 0.0


def test_duplicates_noise_and_aliases():
    observer = LiveSessionObserver(total_nodes=14, aliases={"10.0.0.5": "fs1", "fs1.corp.adapt.lab": "fs1"})
    vector = observer.observe([
        event(0, "share_access", "fs1"), event(0.4, "share_access", "FS1.corp.adapt.lab"),
        event(1, "privilege_assigned", "fs1"), event(2, "other", "fs1", "unknown"),
        event(3, "network_connection", "fs1", "failure", dst_ip="10.0.0.5"),
    ], ControllerState())
    assert value(vector, "attacker_activity") == 0.5      # 1 of 2 real actions succeeded
    assert value(vector, "discovery_activity") == 0.5     # one host, seen under three names


def test_flood_stays_in_range():
    observer = LiveSessionObserver(total_nodes=5)
    vector = observer.observe(
        [event(i, "auth_success", f"h{i}", account=f"u{i}", decoy_id="d") for i in range(200)],
        ControllerState(exposed_decoys=9, monitoring_level=3))
    assert np.all((vector >= 0) & (vector <= 1))


@pytest.mark.parametrize("bad", [{"previous_action": 6}, {"monitoring_level": 4}, {"exposed_decoys": -1}])
def test_bad_controller_state_rejected(bad):
    with pytest.raises(ValueError):
        ControllerState(**bad)
