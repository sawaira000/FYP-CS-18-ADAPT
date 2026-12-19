"""ADAPT deception-control Gymnasium environment.

Episode semantics:

    reset()  -> fresh CyberBattleSim episode (native reset), no decoys
                exposed, monitoring 0.
    step(a)  -> 1. the ADAPT deception action `a` is applied to the live
                   simulation (see environment/action_mapper.py);
                2. the simulated attacker takes
                   `attacker_steps_per_turn` native simulator steps;
                3. an observation is built from real state;
                4. a reward is computed from measured events;
                5. the episode ends (terminated) when the attacker
                   reaches its goal in the simulation, or is truncated
                   at `max_steps`.

The ADAPT agent never takes the attacker's place: the attacker is driven
by the simulator's own `sample_valid_action` mechanism.
"""

from __future__ import annotations

import logging
from typing import Optional

import gymnasium as gym
import numpy as np
from gymnasium import spaces

from environment.action_mapper import (
    ACTION_NAMES,
    DeceptionActionMapper,
    MAX_MONITORING_LEVEL,
)
from environment.attacker_memory import DEFAULT_LOST_INTEREST
from environment.cyberbattle_adapter import CyberBattleAdapter
from environment.observation_builder import build_observation, observation_space
from environment.reward_function import ADAPTRewardFunction, RewardEvents

LOGGER = logging.getLogger(__name__)


class ADAPTDeceptionEnv(gym.Env):
    """Gymnasium environment for ADAPT deception control."""

    metadata = {"render_modes": []}

    def __init__(
        self,
        max_steps: int = 60,
        attacker_steps_per_turn: int = 3,
        seed: Optional[int] = None,
        reward_weights: Optional[dict] = None,
        attacker_profiles: Optional[list] = None,
        attacker_model: str = "v1",
        lost_interest: float = DEFAULT_LOST_INTEREST,
    ):
        super().__init__()

        self.max_steps = max_steps
        self._initial_seed = seed

        self.adapter = CyberBattleAdapter(
            attacker_steps_per_turn=attacker_steps_per_turn,
            attacker_profiles=attacker_profiles,
            attacker_model=attacker_model,
            lost_interest=lost_interest,
        )
        self.action_mapper = DeceptionActionMapper(self.adapter)
        self.reward_function = ADAPTRewardFunction(weights=reward_weights)

        self.action_space = spaces.Discrete(6)
        self.observation_space = observation_space()

        self._reset_episode_state()

    # ------------------------------------------------------------------
    # Episode state
    # ------------------------------------------------------------------

    def _reset_episode_state(self) -> None:
        self.current_step = 0
        self.previous_action = 0
        self.previous_action_valid = True
        self.episode_lateral_moves = 0
        self.episode_decoy_interactions = 0
        self.episode_information_gain = 0
        self.episode_detection = False
        self.episode_customer_data = 0
        self.last_turn_result = None

    # ------------------------------------------------------------------
    # Gym API
    # ------------------------------------------------------------------

    def reset(self, *, seed: Optional[int] = None, options=None):
        selected_seed = seed if seed is not None else self._initial_seed
        self._initial_seed = None

        super().reset(seed=selected_seed)
        if selected_seed is None:
            # Draw the episode seed from the seeded env RNG: passing None on
            # would seed the simulator from the OS and make training runs
            # impossible to reproduce.
            selected_seed = int(self.np_random.integers(2**31 - 1))
        # Seed the simulator RNG (native reset with explicit seed). The
        # attacker profile is drawn from the configured list unless the
        # caller fixes it: reset(options={"profile": "data_thief"}).
        profile = (options or {}).get("profile")
        self.adapter.reset(seed=selected_seed, profile=profile)
        self.action_mapper.reset()
        self._reset_episode_state()

        # Initial attacker turn so the first observation reflects real
        # attacker activity (deception state is empty at episode start).
        self.last_turn_result = self.adapter.run_attacker_turn()
        self._absorb_turn(self.last_turn_result)

        observation = self._build_observation()
        return observation, self._info()

    def step(self, action):
        action = int(action)
        if not self.action_space.contains(action):
            raise ValueError(f"Invalid action id: {action}")

        self.current_step += 1

        # 1. Apply the ADAPT deception action.
        outcome = self.action_mapper.apply(action)
        repeated = action == self.previous_action and action != 0

        # 2. Let the attacker act in the simulation.
        turn = self.adapter.run_attacker_turn()
        self.last_turn_result = turn

        # 3. Measure events.
        decoy_interactions = sum(1 for a in turn.actions if a.touched_decoy)
        succeeded = sum(1 for a in turn.actions if a.succeeded)
        decoy_successes = sum(
            1 for a in turn.actions if a.succeeded and a.touched_decoy
        )
        deception_intel = (
            turn.decoys_discovered
            + turn.decoy_credentials_leaked
            + turn.decoy_customer_data
        )
        monitoring = self.action_mapper.monitoring_level
        detections = decoy_interactions if monitoring > 0 else 0
        missed = decoy_interactions if monitoring == 0 else 0
        if monitoring >= 2:
            detections += turn.lateral_moves

        attacker_held_rotated_creds = self._attacker_used_stale_credential(turn)
        unnecessary = 1 if (succeeded == 0 and decoy_interactions == 0) else 0

        events = RewardEvents(
            attacker_engagement=decoy_successes / max(len(turn.actions), 1),
            decoy_interactions=decoy_interactions,
            information_gain=deception_intel,
            detection=min(detections, 3),
            customer_data=turn.decoy_customer_data,
            unnecessary_action=unnecessary if outcome.success else 0,
            repeated_action=1 if repeated else 0,
            missed_detection=missed,
            invalid_action=0 if outcome.success else 1,
            rotation_churn=attacker_held_rotated_creds,
            content_update=1 if (outcome.success and action in (2, 3, 4)) else 0,
            real_asset_compromise=turn.real_nodes_compromised,
        )

        reward = self.reward_function.calculate(events)

        # 4. Update episode aggregates (single point of update — do NOT
        #    call _absorb_turn here; that helper is only used in reset()).
        self.episode_lateral_moves += turn.lateral_moves
        self.episode_decoy_interactions += decoy_interactions
        self.episode_information_gain += (
            turn.new_nodes_discovered
            + turn.new_credentials_discovered
            + turn.customer_data_found
        )
        self.episode_customer_data += turn.customer_data_found
        if detections > 0:
            self.episode_detection = True
        self.previous_action = action
        self.previous_action_valid = outcome.success

        terminated = bool(turn.done)
        truncated = bool(self.current_step >= self.max_steps) and not terminated

        observation = self._build_observation()
        info = self._info()
        info.update(
            {
                "action_name": ACTION_NAMES[action],
                "action_success": outcome.success,
                "action_reason": outcome.reason,
                "attacker_reward": turn.total_reward,
                "decoy_interactions": decoy_interactions,
                "detections": detections,
                "missed_detections": missed,
                "real_nodes_compromised": turn.real_nodes_compromised,
                "reward_events": {
                    "attacker_engagement": events.attacker_engagement,
                    "decoy_interactions": events.decoy_interactions,
                    "information_gain": events.information_gain,
                    "detection": events.detection,
                    "customer_data": events.customer_data,
                    "unnecessary_action": events.unnecessary_action,
                    "repeated_action": events.repeated_action,
                    "missed_detection": events.missed_detection,
                    "invalid_action": events.invalid_action,
                    "rotation_churn": events.rotation_churn,
                    "content_update": events.content_update,
                    "real_asset_compromise": events.real_asset_compromise,
                },
            }
        )
        return observation, reward, terminated, truncated, info

    def close(self):
        self.adapter.close()

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _absorb_turn(self, turn) -> None:
        """Fold a completed attacker turn into the episode aggregates
        used by the observation builder (used by reset())."""
        self.episode_lateral_moves += turn.lateral_moves
        self.episode_decoy_interactions += sum(
            1 for a in turn.actions if a.touched_decoy
        )
        self.episode_information_gain += (
            turn.new_nodes_discovered
            + turn.new_credentials_discovered
            + turn.customer_data_found
        )
        self.episode_customer_data += turn.customer_data_found

    def _attacker_used_stale_credential(self, turn) -> int:
        """Count attacker `connect` attempts on a decoy with a honeytoken
        credential that ADAPT has rotated out (proof the attacker harvested
        the old fake credential and is re-using it)."""
        return sum(1 for a in turn.actions if a.kind == "connect" and a.stale_credential)

    def _build_observation(self) -> np.ndarray:
        turn = self.last_turn_result
        if turn is None:
            return np.zeros(self.observation_space.shape, dtype=np.float32)
        return build_observation(
            turn_action_count=len(turn.actions),
            turn_successful_actions=sum(1 for a in turn.actions if a.succeeded),
            turn_new_nodes=turn.new_nodes_discovered,
            turn_new_credentials=turn.new_credentials_discovered,
            episode_lateral_moves=self.episode_lateral_moves,
            episode_decoy_interactions=self.episode_decoy_interactions,
            episode_information_gain=self.episode_information_gain,
            episode_detection=self.episode_detection,
            previous_action=self.previous_action,
            owned_nodes=turn.owned_node_count,
            total_nodes=self.adapter.total_node_count,
            exposed_decoys=len(self.adapter.exposed_decoys),
            decoy_pool_size=len(self.adapter.decoy_ids),
            monitoring_level=self.action_mapper.monitoring_level,
            max_monitoring_level=MAX_MONITORING_LEVEL,
            last_action_success=self.previous_action_valid,
        )

    def _info(self) -> dict:
        return {
            "attacker_profile": self.adapter.profile,
            "step": self.current_step,
            "exposed_decoys": len(self.adapter.exposed_decoys),
            "monitoring_level": self.action_mapper.monitoring_level,
        }
