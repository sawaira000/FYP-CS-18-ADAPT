"""Adapter between Microsoft CyberBattleSim and the ADAPT environment.

Layer classification (see docs/environment.md):

- NATIVE CyberBattleSim: environment creation, reset, attacker stepping,
  action sampling/masking, discovery/credential/lateral-move outcomes.
- ADAPT CUSTOM: the scripted-attacker driver settings, the decoy exposure
  bookkeeping and the monitoring/detection abstraction.

The attacker chooses among the simulator's own valid actions, weighted by
its profile. With attacker model v2 it also remembers and has a goal
(environment/attacker_memory.py). Every quantity reported by this adapter is read from real
simulation state; nothing is invented.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

import numpy as np
from cyberbattle.simulation import model as m

from environment.adapt_scenario import (
    DECOY_POOL_SIZE,
    decoy_pool,
    new_adapt_cyberbattle_env,
)
from environment.attacker_memory import (
    ATTACKER_MODELS,
    DEFAULT_LOST_INTEREST,
    GOALS,
    AttackerMemory,
)

LOGGER = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Attacker behaviour profiles (ADAPT custom, on native action sampling)
# ---------------------------------------------------------------------------
# Every attacker step draws `PROFILE_CANDIDATES` valid native actions and
# picks one with probability proportional to the profile's weight for the
# action's category. Categories are read from the simulator's own
# vulnerability definitions (the outcome the vulnerability *would* have);
# the attacker never sees ADAPT state. "random" is the upstream random
# agent. Profiles give PPO different behaviours to adapt to (proposal 4.3:
# "modify the deception environment in response to at least two different
# attacker behavioural patterns").
ATTACKER_PROFILES: Dict[str, Dict[str, float]] = {
    "random": {},
    # harvests credentials and re-uses them -> rotating fake creds pays off
    "credential_harvester": {"credential": 8.0, "connect": 5.0, "discovery": 1.0,
                             "data": 0.2, "escalation": 1.0, "other": 0.3},
    # hunts for documents / data -> fresh fake documents keep it engaged
    "data_thief": {"data": 10.0, "discovery": 3.0, "credential": 0.5,
                   "connect": 0.5, "escalation": 0.5, "other": 0.3},
    # moves between machines as fast as possible
    "lateral_mover": {"connect": 8.0, "escalation": 4.0, "credential": 2.0,
                      "discovery": 1.0, "data": 0.2, "other": 0.3},
}
PROFILE_NAMES: List[str] = list(ATTACKER_PROFILES)
PROFILE_CANDIDATES = 12


@dataclass
class AttackerActionRecord:
    """One attacker action executed in the simulation this turn."""

    kind: str                 # local_vulnerability | remote_vulnerability | connect
    source_node: str
    target_node: Optional[str]
    reward: float
    succeeded: bool           # native reward > 0
    touched_decoy: bool        # action referenced a decoy node
    credential: Optional[str] = None   # connect: credential the attacker used
    stale_credential: bool = False     # connect with a rotated-out honeytoken


@dataclass
class AttackerTurnResult:
    """Aggregated outcome of one full attacker turn (k simulator steps)."""

    actions: List[AttackerActionRecord] = field(default_factory=list)
    new_nodes_discovered: int = 0
    new_credentials_discovered: int = 0
    lateral_moves: int = 0
    customer_data_found: int = 0
    escalations: int = 0
    # Deception-specific measurements (what the defender actually wants):
    decoys_discovered: int = 0          # decoy nodes newly discovered this turn
    decoy_credentials_leaked: int = 0   # credentials leaked by decoy-touching actions
    decoy_customer_data: int = 0        # planted documents opened on decoys
    real_nodes_compromised: int = 0     # NEW real (non-decoy) nodes owned this turn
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
        attacker_profiles: Optional[List[str]] = None,
        attacker_model: str = "v1",
        lost_interest: float = DEFAULT_LOST_INTEREST,
    ):
        if attacker_model not in ATTACKER_MODELS:
            raise ValueError(f"unknown attacker model: {attacker_model}")
        self.attacker_model = attacker_model
        self.lost_interest = lost_interest
        self._memory: Optional[AttackerMemory] = None   # v2 only
        self._service_versions: Dict[str, int] = {}
        self.attacker_steps_per_turn = attacker_steps_per_turn
        self.attacker_profiles = list(attacker_profiles or ["random"])
        unknown = set(self.attacker_profiles) - set(ATTACKER_PROFILES)
        if unknown:
            raise ValueError(f"unknown attacker profiles: {sorted(unknown)}")
        self.profile = self.attacker_profiles[0]
        self._rng = np.random.default_rng(0)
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

    def reset(self, seed: Optional[int] = None, profile: Optional[str] = None) -> None:
        """Native reset. The attacker profile is `profile` if given, else
        drawn (seeded) from the configured profile list."""
        self._rng = np.random.default_rng(seed)
        if profile is not None:
            if profile not in ATTACKER_PROFILES:
                raise ValueError(f"unknown attacker profile: {profile}")
            self.profile = profile
        else:
            self.profile = self.attacker_profiles[
                int(self._rng.integers(len(self.attacker_profiles)))]
        observation, _ = self.gym_env.reset(seed=seed)
        # The attacker's action sampler draws from the discriminated-union
        # space RNG, which Gymnasium does not seed on env.reset. Seed it
        # explicitly for reproducibility.
        from gymnasium.utils import seeding as gym_seeding

        self.gym_env.action_space.union_np_random, _ = gym_seeding.np_random(seed)
        self._last_observation = observation
        self._refresh_discovered_nodes(observation)
        self.exposed_decoys = set()
        self._service_versions = {}
        if self.attacker_model == "v2":
            self._memory = AttackerMemory(GOALS[self.profile], self.lost_interest)

    def service_changed(self, decoy_id: str) -> None:
        """Called when ADAPT moves a decoy service: it looks new to the attacker."""
        self._service_versions[decoy_id] = self._service_versions.get(decoy_id, 0) + 1

    # ------------------------------------------------------------------
    # Attacker turn
    # ------------------------------------------------------------------

    def run_attacker_turn(self) -> AttackerTurnResult:
        """Run `attacker_steps_per_turn` simulator steps with the native
        random-action mechanism and report measured outcomes."""
        owned_before = set(self.owned_node_ids())
        result = AttackerTurnResult(owned_node_count=len(owned_before))
        result.discovered_node_count = len(self._discovered_nodes)
        known_decoys = {n for n in self._discovered_nodes if self.is_decoy(n)}

        for _ in range(self.attacker_steps_per_turn):
            if result.done:
                break
            try:
                action = self._choose_attacker_action()
            except Exception:  # pragma: no cover - no valid action available
                LOGGER.warning("No valid attacker action available; ending turn")
                result.done = True
                break
            record = self._describe_action(action)
            if self._memory is not None:
                self._memory.remember(self._contact_keys(action, record))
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
            customer_data = int(observation["customer_data_found"])
            result.customer_data_found += customer_data
            if int(observation["escalation"]) > 0:
                result.escalations += 1

            if record.touched_decoy:
                result.decoy_credentials_leaked += used_slots
                result.decoy_customer_data += customer_data

        decoys_now = {n for n in self._discovered_nodes if self.is_decoy(n)}
        result.decoys_discovered = len(decoys_now - known_decoys)

        owned_after = set(self.owned_node_ids())
        result.real_nodes_compromised = sum(
            1 for n in owned_after - owned_before if not self.is_decoy(n)
        )
        result.owned_node_count = len(owned_after)
        result.discovered_node_count = len(self._discovered_nodes)
        return result

    # ------------------------------------------------------------------
    # Profile-driven attacker action choice
    # ------------------------------------------------------------------

    def _outcome_category(self, vulnerability_id: str, node_id: Optional[str]) -> str:
        info = self.environment.vulnerability_library.get(vulnerability_id)
        if info is None and node_id is not None:
            try:
                info = self.environment.get_node(node_id).vulnerabilities.get(vulnerability_id)
            except Exception:
                info = None
        if info is None:
            return "other"
        outcome = info.outcome
        if isinstance(outcome, m.LeakedCredentials):
            return "credential"
        if isinstance(outcome, m.CustomerData):
            return "data"
        if isinstance(outcome, m.LeakedNodesId):
            return "discovery"
        if isinstance(outcome, (m.PrivilegeEscalation, m.LateralMove)):
            return "escalation"
        return "other"

    def action_category(self, action) -> str:
        ids = self.gym_env.identifiers
        if "connect" in action:
            return "connect"
        if "local_vulnerability" in action:
            node_idx, vuln_idx = (int(x) for x in action["local_vulnerability"])
            return self._outcome_category(ids.local_vulnerabilities[vuln_idx],
                                          self._node_id_of(node_idx))
        _src, tgt, vuln_idx = (int(x) for x in action["remote_vulnerability"])
        return self._outcome_category(ids.remote_vulnerabilities[vuln_idx],
                                      self._node_id_of(tgt))

    def _choose_attacker_action(self):
        weights = ATTACKER_PROFILES[self.profile]
        if self._memory is not None:
            return self._choose_with_memory(weights)
        if not weights:
            return self.gym_env.sample_valid_action()
        mask = self.gym_env.compute_action_mask()
        candidates = []
        tries = 0
        while len(candidates) < PROFILE_CANDIDATES and tries < 40 * PROFILE_CANDIDATES:
            tries += 1
            action = self.gym_env.sample_action_in_range()
            if self.gym_env.apply_mask(action, mask):
                candidates.append(action)
        if not candidates:
            return self.gym_env.sample_valid_action()
        w = np.array([weights.get(self.action_category(a), 1.0) for a in candidates])
        return candidates[int(self._rng.choice(len(candidates), p=w / w.sum()))]

    def _choose_with_memory(self, weights: Dict[str, float]):
        """v2: as v1, but known decoy contacts are skipped and decoys lose
        weight once they have nothing new to offer."""
        mask = self.gym_env.compute_action_mask()
        found = [
            (n, self.environment.get_node(n), self._service_versions.get(n, 0))
            for n in self._discovered_nodes if self.is_decoy(n)
        ]
        decoy_weight = self._memory.decoy_weight(found)
        candidates, w = [], []
        for _ in range(40 * PROFILE_CANDIDATES):
            action = self.gym_env.sample_action_in_range()
            if not self.gym_env.apply_mask(action, mask):
                continue
            record = self._describe_action(action)
            if record.touched_decoy and self._memory.knows(self._contact_keys(action, record)):
                continue
            candidates.append(action)
            w.append(weights.get(self.action_category(action), 1.0)
                     * (decoy_weight if record.touched_decoy else 1.0))
            if len(candidates) == PROFILE_CANDIDATES:
                break
        total = sum(w)
        if total <= 0:
            return candidates[0] if candidates else self.gym_env.sample_valid_action()
        return candidates[int(self._rng.choice(len(candidates), p=np.array(w) / total))]

    def _contact_keys(self, action, record: AttackerActionRecord) -> list:
        """Identity of a decoy contact, including the current content version."""
        node_id = record.target_node
        if not record.touched_decoy:
            return []
        if "connect" in action:
            version = self._service_versions.get(node_id, 0)
            port = self.gym_env.identifiers.ports[int(action["connect"][2])]
            node = self.environment.get_node(node_id)
            keys = [AttackerMemory.attempt_key(node_id, port, record.credential, version)]
            if any(s.name == port and record.credential in s.allowedCredentials for s in node.services):
                keys.append(AttackerMemory.login_key(node_id, version))
            return keys
        ids = self.gym_env.identifiers
        if "local_vulnerability" in action:
            vuln_id = ids.local_vulnerabilities[int(action["local_vulnerability"][1])]
        else:
            vuln_id = ids.remote_vulnerabilities[int(action["remote_vulnerability"][2])]
        info = (self.environment.get_node(node_id).vulnerabilities.get(vuln_id)
                or self.environment.vulnerability_library.get(vuln_id))
        return [AttackerMemory.exploit_key(node_id, vuln_id, info)]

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
        credential = None
        # The public observation does not carry the credential strings
        # (only a (node, port) matrix), so read the simulator's own cache
        # read-only. Index semantics are identical to action["connect"][3].
        cache = getattr(self.gym_env, "_CyberBattleEnv__credential_cache", None) or []
        cred_index = int(action["connect"][3])
        if 0 <= cred_index < len(cache):
            credential = cache[cred_index].credential
        return AttackerActionRecord(
            kind="connect",
            source_node=source or "?",
            target_node=target,
            reward=0.0,
            succeeded=False,
            touched_decoy=self.is_decoy(target),
            credential=credential,
            stale_credential=self._is_stale_honeytoken(target, credential),
        )

    def _is_stale_honeytoken(self, target: Optional[str], credential: Optional[str]) -> bool:
        """True when the attacker presents a harvested honeytoken that the
        target decoy does not accept: one ADAPT has rotated out, or one
        planted on a different decoy (credential stuffing). Either is a
        high-fidelity detection of credential theft in a real deployment.
        (CyberBattleEnv clips negative rewards to 0, so the native
        WRONG_PASSWORD penalty is not visible; the credential is checked.)"""
        if not (self.is_decoy(target) and credential):
            return False
        if not (credential.startswith("adapt_fake_cred_")
                or credential.startswith("rotated_cred_")):
            return False
        node = self.environment.get_node(target)
        accepted = {c for svc in node.services for c in svc.allowedCredentials}
        return credential not in accepted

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
