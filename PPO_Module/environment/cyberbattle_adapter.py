"""Adapter between Microsoft CyberBattleSim and the ADAPT environment.

Layer classification (see docs/environment.md):

- NATIVE CyberBattleSim: environment creation, reset, attacker stepping,
  action sampling/masking, discovery/credential/lateral-move outcomes.
- ADAPT CUSTOM: the scripted-attacker driver settings, the decoy exposure
  bookkeeping and the monitoring/detection abstraction.

The attacker is driven by the simulator's own `sample_valid_action`
mechanism, i.e. it behaves exactly like the upstream random baseline
agent. Every quantity reported by this adapter is read from real
simulation state; nothing is invented.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from cyberbattle.simulation import model as m

from environment.adapt_scenario import (
    DECOY_POOL_SIZE,
    decoy_pool,
    new_adapt_cyberbattle_env,
)

LOGGER = logging.getLogger(__name__)


@dataclass
class AttackerActionRecord:
    """One attacker action executed in the simulation this turn."""

    kind: str                 # local_vulnerability | remote_vulnerability | connect
    source_node: str
    target_node: Optional[str]
    reward: float
    succeeded: bool           # native reward > 0
    touched_decoy: bool        # action referenced a decoy node


@dataclass
class AttackerTurnResult:
    """Aggregated outcome of one full attacker turn (k simulator steps)."""

    actions: List[AttackerActionRecord] = field(default_factory=list)
    new_nodes_discovered: int = 0
    new_credentials_discovered: int = 0
    lateral_moves: int = 0
    customer_data_found: int = 0
    escalations: int = 0
    owned_node_count: int = 0
    discovered_node_count: int = 0
    total_reward: float = 0.0
    done: bool = False


class CyberBattleAdapter:
    """Owns the CyberBattleSim instance and drives the simulated attacker."""

    def __init__(
        self,
        attacker_steps_per_turn: int = 3,
        maximum_node_count: int = 24,
        maximum_total_credentials: int = 100,
    ):
        self.attacker_steps_per_turn = attacker_steps_per_turn
        self.gym_env = new_adapt_cyberbattle_env(
            maximum_node_count=maximum_node_count,
            maximum_total_credentials=maximum_total_credentials,
        )
        self.decoy_ids: Dict[int, str] = decoy_pool()
        self._decoy_id_set: Set[str] = set(self.decoy_ids.values())
        self._last_observation = None
        self._discovered_nodes: List[str] = []
        self.exposed_decoys: Set[int] = set()

    # ------------------------------------------------------------------
    # Introspection helpers
    # ------------------------------------------------------------------

    @property
    def environment(self) -> m.Environment:
        """The live (mutable) CyberBattleSim environment."""
        return self.gym_env.environment

    @property
    def total_node_count(self) -> int:
        return len(self.environment.network.nodes)

    def _refresh_discovered_nodes(self, observation) -> None:
        self._discovered_nodes = list(observation["_discovered_nodes"])

    def _node_id_of(self, external_index: int) -> Optional[str]:
        if 0 <= external_index < len(self._discovered_nodes):
            return self._discovered_nodes[external_index]
        return None

    def owned_node_ids(self) -> List[str]:
        """Node IDs currently owned by the attacker (real sim state)."""
        if self._last_observation is None:
            return []
        privilege = self._last_observation["nodes_privilegelevel"]
        return [
            self._discovered_nodes[i]
            for i, level in enumerate(privilege[: len(self._discovered_nodes)])
            if level > 0
        ]

    def is_decoy(self, node_id: Optional[str]) -> bool:
        return node_id is not None and node_id in self._decoy_id_set

    # ------------------------------------------------------------------
    # Episode control
    # ------------------------------------------------------------------

    def reset(self, seed: Optional[int] = None) -> None:
        observation, _ = self.gym_env.reset(seed=seed)
        # The attacker's action sampler draws from the discriminated-union
        # space RNG, which Gymnasium does not seed on env.reset. Seed it
        # explicitly for reproducibility.
        from gymnasium.utils import seeding as gym_seeding

        self.gym_env.action_space.union_np_random, _ = gym_seeding.np_random(seed)
        self._last_observation = observation
        self._refresh_discovered_nodes(observation)
        self.exposed_decoys = set()

    # ------------------------------------------------------------------
    # Attacker turn
    # ------------------------------------------------------------------

    def run_attacker_turn(self) -> AttackerTurnResult:
        """Run `attacker_steps_per_turn` simulator steps with the native
        random-action mechanism and report measured outcomes."""
        result = AttackerTurnResult(owned_node_count=len(self.owned_node_ids()))
        result.discovered_node_count = len(self._discovered_nodes)

        for _ in range(self.attacker_steps_per_turn):
            if result.done:
                break
            try:
                action = self.gym_env.sample_valid_action()
            except Exception:  # pragma: no cover - no valid action available
                LOGGER.warning("No valid attacker action available; ending turn")
                result.done = True
                break
            record = self._describe_action(action)
            observation, reward, terminated, truncated, _info = self.gym_env.step(
                action
            )
            self._last_observation = observation
            self._refresh_discovered_nodes(observation)

            record.reward = float(reward)
            record.succeeded = float(reward) > 0.0
            result.actions.append(record)
            result.total_reward += float(reward)
            result.done = bool(terminated)

            result.new_nodes_discovered += int(
                observation["newly_discovered_nodes_count"]
            )
            leaked = observation["leaked_credentials"]
            used_slots = sum(
                1 for slot in leaked if int(slot[0]) == 1
            )
            result.new_credentials_discovered += used_slots
            result.lateral_moves += int(observation["lateral_move"])
            result.customer_data_found += int(observation["customer_data_found"])
            if int(observation["escalation"]) > 0:
                result.escalations += 1

        result.owned_node_count = len(self.owned_node_ids())
        result.discovered_node_count = len(self._discovered_nodes)
        return result

    def _describe_action(self, action) -> AttackerActionRecord:
        """Classify a sampled simulator action (kind + node references)."""
        if "local_vulnerability" in action:
            source = self._node_id_of(int(action["local_vulnerability"][0]))
            return AttackerActionRecord(
                kind="local_vulnerability",
                source_node=source or "?",
                target_node=source,
                reward=0.0,
                succeeded=False,
                touched_decoy=self.is_decoy(source),
            )
        if "remote_vulnerability" in action:
            source = self._node_id_of(int(action["remote_vulnerability"][0]))
            target = self._node_id_of(int(action["remote_vulnerability"][1]))
            return AttackerActionRecord(
                kind="remote_vulnerability",
                source_node=source or "?",
                target_node=target,
                reward=0.0,
                succeeded=False,
                touched_decoy=self.is_decoy(target),
            )
        source = self._node_id_of(int(action["connect"][0]))
        target = self._node_id_of(int(action["connect"][1]))
        return AttackerActionRecord(
            kind="connect",
            source_node=source or "?",
            target_node=target,
            reward=0.0,
            succeeded=False,
            touched_decoy=self.is_decoy(target),
        )

    # ------------------------------------------------------------------
    # Decoy exposure (ADAPT custom logic on native machinery)
    # ------------------------------------------------------------------

    def expose_decoy(self, index: int) -> bool:
        """Make decoy `index` discoverable by the attacker.

        Injects a local `DecoyLeak{index}` vulnerability into the global
        vulnerability library of the live environment. The simulator's
        native mask/discovery code then makes it selectable by the attacker
        from any node it owns; triggering it leaks the decoy node ID
        through the regular `LeakedNodesId` outcome processing.
        """
        if index < 0 or index >= DECOY_POOL_SIZE or index in self.exposed_decoys:
            return False

        vulnerability_id = f"DecoyLeak{index}"
        decoy_id = self.decoy_ids[index]
        self.environment.vulnerability_library[vulnerability_id] = m.VulnerabilityInfo(
            description=f"ADAPT decoy leak pointing at {decoy_id}",
            type=m.VulnerabilityType.LOCAL,
            outcome=m.LeakedNodesId([decoy_id]),
            reward_string="A decoy service was discovered",
            cost=1.0,
        )
        self.exposed_decoys.add(index)
        return True

    def close(self) -> None:
        self.gym_env.close()
