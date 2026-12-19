"""Baseline policies for ADAPT evaluation.

Both baselines act on the same observation as the PPO policy but use
fixed decision rules, evaluated under identical episode conditions.
"""

from __future__ import annotations

import numpy as np


class RandomPolicy:
    """Uniformly random action selection (seeded)."""

    def __init__(self, seed: int = 0):
        self.rng = np.random.default_rng(seed)

    def act(self, observation) -> int:
        return int(self.rng.integers(0, 6))


class FixedBaselinePolicy:
    """Simple deterministic deception playbook.

    Rule: always keep one more decoy exposed than the attacker's current
    engagement suggests, raise monitoring as soon as any decoy
    interaction occurred, rotate credentials when the attacker is
    actively harvesting credentials, otherwise maintain.

    Observation order (environment/observation_builder.py):
    0 attacker_activity, 1 discovery_activity, 2 credential_access,
    3 lateral_movement, 4 decoy_interaction, 5 information_gain,
    6 detection, 7 previous_action, 8 attacker_progression,
    9 deception_configuration, 10 monitoring_level, 11 last_action_success
    """

    def act(self, observation) -> int:
        vector = np.asarray(observation, dtype=np.float32)
        attacker_activity = float(vector[0])
        credential_access = float(vector[2])
        decoy_interaction = float(vector[4])
        monitoring = float(vector[10])
        configuration = float(vector[9])

        if decoy_interaction > 0 and monitoring < 1.0:
            return 5  # increase monitoring on first decoy contact
        if attacker_activity > 0.3 and credential_access > 0.3:
            return 2  # rotate fake credentials under credential theft
        if attacker_activity > 0.1 and configuration < 0.75:
            return 1  # expose another decoy while the attacker is busy
        return 0  # maintain


class SetupPlaybookPolicy:
    """Strongest non-adaptive playbook found by hand: expose every decoy,
    raise monitoring to the maximum, then keep the configuration. It never
    changes decoy content, whatever the attacker does. PPO has to beat
    this to show that adapting to the attacker is worth it."""

    def act(self, observation) -> int:
        vector = np.asarray(observation, dtype=np.float32)
        if vector[9] < 1.0:      # deception_configuration
            return 1             # expose_new_decoy
        if vector[10] < 1.0:     # monitoring_level
            return 5             # increase_monitoring
        return 0                 # maintain


class RefreshCyclePolicy:
    """Strongest script that ignores the attacker: set up like the setup
    playbook, then refresh credentials, documents and services in turn,
    one refresh every `every` steps."""

    name = "refresh_cycle"

    def __init__(self, every: int = 2):
        self.every = every
        self._setup = SetupPlaybookPolicy()
        self._waited = 0

    def act(self, observation) -> int:
        if observation[9] == 0:  # no decoy yet: a new episode
            self._waited = 0
        action = self._setup.act(observation)
        if action != 0:
            return action
        self._waited += 1
        if self._waited % self.every:
            return 0
        return (2, 3, 4)[(self._waited // self.every) % 3]


BASELINE_POLICIES = {
    "random": RandomPolicy,
    "fixed": FixedBaselinePolicy,
    "setup_playbook": SetupPlaybookPolicy,
    "refresh_cycle": RefreshCyclePolicy,
}
