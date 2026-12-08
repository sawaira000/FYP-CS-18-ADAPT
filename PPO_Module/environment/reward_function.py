"""ADAPT reward function.

The reward is computed from measurable simulation events only (native
CyberBattleSim outcomes plus ADAPT deception telemetry). Weights live in
`config/reward_config.yaml`.

Reward events (all measured):

Positive:
- attacker_engagement   attacker actions that succeeded (native reward > 0)
- decoy_interaction     attacker actions referencing a decoy node
- information_gain      new nodes / credentials / documents discovered
- detection             attacker touched a decoy while monitoring active
- customer_data         attacker opened a planted fake document
- stale_credential_use  attacker attempted a connection with a credential
                        invalidated by an ADAPT rotation (proof the
                        attacker had harvested the old fake credential)

Negative:
- unnecessary_action    action applied while the attacker was idle or
                        action had no effect
- repeated_action       same non-maintain action applied twice in a row
- missed_detection      decoy interaction occurred while monitoring = 0
- invalid_action        action failed its preconditions

Worked example
--------------
Attacker turn: 3 actions, 1 succeeded, 0 touched decoys, 1 new node.
ADAPT action: expose_new_decoy (success, first of episode), monitoring 0.
    engagement  = 1/3           * w_attacker_engagement
    info_gain   = 1 node        * w_information_gain
    detection   = 0, decoy      = 0, missed = 0
    action terms = 0
    total = (1/3)*0.5 + 1*0.15 = 0.317
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import yaml


@dataclass
class RewardEvents:
    """Measured events for one ADAPT step."""

    attacker_engagement: float = 0.0     # normalized success fraction
    decoy_interactions: int = 0
    information_gain: int = 0            # new nodes + creds + documents
    detection: int = 0
    customer_data: int = 0
    unnecessary_action: int = 0
    repeated_action: int = 0
    missed_detection: int = 0
    invalid_action: int = 0
    rotation_churn: int = 0


DEFAULT_WEIGHTS = {
    "attacker_engagement": 0.5,
    "decoy_interaction": 0.6,
    "information_gain": 0.15,
    "detection": 1.0,
    "customer_data": 0.8,
    "unnecessary_action": -0.4,
    "repeated_action": -0.3,
    "missed_detection": -0.5,
    "invalid_action": -1.0,
    "rotation_churn": 0.4,
}


class ADAPTRewardFunction:
    """Configurable, event-based reward function."""

    def __init__(self, weights: Optional[dict] = None):
        self.weights = dict(DEFAULT_WEIGHTS)
        if weights:
            self.weights.update(weights)

    @classmethod
    def from_yaml(cls, path) -> "ADAPTRewardFunction":
        config_file = Path(path)
        if config_file.exists():
            with config_file.open("r", encoding="utf-8") as handle:
                data = yaml.safe_load(handle) or {}
            weights = data.get("reward_weights", {})
        else:
            weights = {}
        return cls(weights=weights)

    def calculate(self, events: RewardEvents) -> float:
        w = self.weights
        reward = (
            events.attacker_engagement * w["attacker_engagement"]
            + events.decoy_interactions * w["decoy_interaction"]
            + events.information_gain * w["information_gain"]
            + events.detection * w["detection"]
            + events.customer_data * w["customer_data"]
            + events.unnecessary_action * w["unnecessary_action"]
            + events.repeated_action * w["repeated_action"]
            + events.missed_detection * w["missed_detection"]
            + events.invalid_action * w["invalid_action"]
            + events.rotation_churn * w["rotation_churn"]
        )
        return float(reward)
