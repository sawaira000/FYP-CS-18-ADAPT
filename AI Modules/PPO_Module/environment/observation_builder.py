"""ADAPT observation builder.

Turns real CyberBattleSim state and ADAPT deception state into a flat,
Gymnasium `Box(0, 1)` observation for the PPO policy.

Feature table (name, source, derivation):

| # | feature            | source / derivation                                | type    |
|---|--------------------|----------------------------------------------------|---------|
| 0 | attacker_activity  | fraction of attacker actions this turn with native  | derived |
|   |                    | reward > 0 (succeeded)                              |         |
| 1 | discovery_activity | new nodes discovered this turn / attacker steps    | derived |
| 2 | credential_access  | new credentials leaked this turn / attacker steps  | derived |
| 3 | lateral_movement   | cumulative lateral moves / 6 (capped)              | derived |
| 4 | decoy_interaction  | cumulative attacker actions referencing a decoy /  | derived |
|   |                    | 10 (capped)                                        |         |
| 5 | information_gain   | cumulative (nodes + creds + documents) discovered  | derived |
|   |                    | / 20 (capped)                                      |         |
| 6 | detection          | 1.0 if any detection event this episode            | derived |
| 7 | previous_action    | previous ADAPT action id / 5                        | direct  |
| 8 | attacker_progress  | nodes owned by attacker / total nodes               | derived |
| 9 | deception_config   | exposed decoys / pool size                         | direct  |
|10 | monitoring_level   | monitoring level / 3                               | direct  |
|11 | last_action_success| 1.0 if the previous ADAPT action succeeded          | direct  |

No feature reads future simulation state; every value is derived from
the current episode history and the live observation.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, List

import numpy as np

if TYPE_CHECKING:  # Gymnasium is only needed for training, not for serving
    from gymnasium import spaces

OBSERVATION_FEATURES = [
    "attacker_activity",
    "discovery_activity",
    "credential_access",
    "lateral_movement",
    "decoy_interaction",
    "information_gain",
    "detection",
    "previous_action",
    "attacker_progression",
    "deception_configuration",
    "monitoring_level",
    "last_action_success",
]

OBSERVATION_SIZE = len(OBSERVATION_FEATURES)


def observation_space() -> spaces.Box:
    from gymnasium import spaces

    return spaces.Box(low=0.0, high=1.0, shape=(OBSERVATION_SIZE,), dtype=np.float32)


def validate_observation(observation) -> np.ndarray:
    """Return the observation as a float32 vector; reject wrong shape or range."""
    vector = np.asarray(observation, dtype=np.float32).flatten()
    if vector.shape != (OBSERVATION_SIZE,):
        raise ValueError(
            f"Observation must contain exactly {OBSERVATION_SIZE} features "
            f"(expected order: {OBSERVATION_FEATURES}); got shape {vector.shape}."
        )
    if not np.all(np.isfinite(vector)):
        raise ValueError("Observation contains non-finite values.")
    if np.any(vector < 0.0) or np.any(vector > 1.0):
        raise ValueError("Observation values must lie in [0, 1].")
    return vector


def _cap(value: float, limit: float) -> float:
    return float(min(value / limit, 1.0)) if limit > 0 else 0.0


def build_observation(
    *,
    turn_action_count: int,
    turn_successful_actions: int,
    turn_new_nodes: int,
    turn_new_credentials: int,
    episode_lateral_moves: int,
    episode_decoy_interactions: int,
    episode_information_gain: int,
    episode_detection: bool,
    previous_action: int,
    owned_nodes: int,
    total_nodes: int,
    exposed_decoys: int,
    decoy_pool_size: int,
    monitoring_level: int,
    max_monitoring_level: int,
    last_action_success: bool,
) -> np.ndarray:
    """Assemble the flat observation vector (all values in [0, 1])."""
    denominator = max(turn_action_count, 1)
    values: List[float] = [
        turn_successful_actions / denominator,
        turn_new_nodes / denominator,
        turn_new_credentials / denominator,
        _cap(episode_lateral_moves, 6.0),
        _cap(episode_decoy_interactions, 10.0),
        _cap(episode_information_gain, 20.0),
        1.0 if episode_detection else 0.0,
        previous_action / 5.0,
        _cap(owned_nodes, float(max(total_nodes, 1))),
        _cap(exposed_decoys, float(max(decoy_pool_size, 1))),
        _cap(monitoring_level, float(max_monitoring_level)),
        1.0 if last_action_success else 0.0,
    ]
    return np.asarray(values, dtype=np.float32)
