"""ADAPT reward function.

The reward is computed from measurable simulation events only (native
CyberBattleSim outcomes plus ADAPT deception telemetry). Weights live in
`config/reward_config.yaml`.

Reward events (all measured):

Positive:
- attacker_engagement   fraction of attacker actions that succeeded AGAINST
                        A DECOY (engagement with real assets is not a win)
- decoy_interaction     attacker actions referencing a decoy node
- information_gain      deception intelligence: decoys discovered, fake
                        credentials harvested and fake documents opened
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
- content_update        operational cost of changing decoy content
                        (rotating credentials, regenerating documents,
                        moving a service): not free in a real deployment
                        and every change risks revealing the deception
- real_asset_compromise attacker took ownership of a REAL (non-decoy) node;
                        the defender must never be rewarded for this

Worked example
--------------
Attacker turn: 3 actions, 1 succeeded against a decoy (so it also
touched a decoy), monitoring 1, 1 decoy discovered.
ADAPT action: expose_new_decoy (success).
    engagement  = 1/3           * 0.5   = 0.167
    decoy       = 1             * 0.6   = 0.600
    info_gain   = 1 decoy       * 0.15  = 0.150
    detection   = 1             * 1.0   = 1.000
    total = 1.917
If the same turn had also compromised one real server:
    total = 1.917 - 1.5 = 0.417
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
    content_update: int = 0
    real_asset_compromise: int = 0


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
    "rotation_churn": 1.5,
    "content_update": -0.3,
    "real_asset_compromise": -1.5,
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
            + events.content_update * w["content_update"]
            + events.real_asset_compromise * w["real_asset_compromise"]
        )
        return float(reward)
