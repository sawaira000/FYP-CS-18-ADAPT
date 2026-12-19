"""Live observation adapter: canonical log events -> the 12 PPO inputs.

The policy was trained on simulator measurements, so every input must keep
the simulator's MEANING, not only its 0-1 range. This class keeps the
per-session totals and passes them to the same `build_observation()` the
simulator uses. Needs neither CyberBattleSim nor Gymnasium.

How each simulator quantity is measured from logs:

| simulator                  | live logs                                           |
|----------------------------|-----------------------------------------------------|
| attacker action            | one event; repeats of the same event within 1 s are |
|                            | one action                                          |
| action succeeded           | outcome == success                                  |
| node discovered            | host seen for the first time in this session        |
| credential leaked          | account / service ticket used for the first time,   |
|                            | or a honeytoken account presented                   |
| lateral move, owned node   | first successful login or remote session on a host  |
| decoy interaction          | event on a decoy or using a honeytoken              |
| document opened            | first successful access to a file on a decoy        |
| detection                  | decoy contact while monitoring level > 0            |

Known approximation: logs show attempts and results, not what the attacker
learned. Discovery and credential counts are therefore later and lower than
in the simulator (a host counts when contacted, not when it is found).

LightGBM output is deliberately NOT mixed in: class probabilities have no
counterpart in the simulator. The classification travels next to the
decision (risk, alerts, dashboard), not inside this vector.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, Mapping, Optional, Set, Tuple

import numpy as np

from adapt_core.enums import EventType, Outcome
from adapt_core.events import CanonicalEvent
from environment.actions import ACTION_NAMES, MAX_MONITORING_LEVEL
from environment.observation_builder import build_observation

DUPLICATE_SECONDS = 1.0
# Not attacker actions by themselves: side effects of a login, or unmapped noise.
IGNORED = {EventType.PRIVILEGE_ASSIGNED, EventType.OTHER}
LOGINS = {EventType.AUTH_SUCCESS, EventType.REMOTE_SESSION}


@dataclass(frozen=True)
class ControllerState:
    """What ADAPT itself knows when the observation is built."""

    previous_action: int = 0
    last_action_success: bool = True
    exposed_decoys: int = 0
    monitoring_level: int = 0

    def __post_init__(self):
        if self.previous_action not in ACTION_NAMES:
            raise ValueError(f"unknown previous_action {self.previous_action}")
        if not 0 <= self.monitoring_level <= MAX_MONITORING_LEVEL:
            raise ValueError(f"monitoring_level must be 0-{MAX_MONITORING_LEVEL}")
        if self.exposed_decoys < 0:
            raise ValueError("exposed_decoys must not be negative")


class LiveSessionObserver:
    """Running totals of ONE attacker session. Create one per session."""

    def __init__(self, total_nodes: int, decoy_pool_size: int = 4,
                 aliases: Optional[Mapping[str, str]] = None):
        """total_nodes: hosts in the lab. aliases: IP or FQDN -> host name, so
        one machine is not counted twice."""
        if total_nodes < 1 or decoy_pool_size < 1:
            raise ValueError("total_nodes and decoy_pool_size must be at least 1")
        self.total_nodes = total_nodes
        self.decoy_pool_size = decoy_pool_size
        self._aliases = {k.lower(): v.lower() for k, v in (aliases or {}).items()}
        self._hosts: Set[str] = set()
        self._owned: Set[str] = set()
        self._credentials: Set[str] = set()
        self._documents: Set[Tuple[str, str]] = set()
        self._last_seen: Dict[tuple, float] = {}
        self._lateral_moves = 0
        self._decoy_interactions = 0
        self._information_gain = 0
        self._detected = False

    def _host(self, name: str) -> str:
        name = name.lower()
        return self._aliases.get(name, name)

    def _is_duplicate(self, event: CanonicalEvent) -> bool:
        key = (event.event_type, event.outcome, self._host(event.host), event.account,
               event.resource, event.command, str(event.dst_ip), event.dst_port)
        now = event.ts.timestamp()
        previous = self._last_seen.get(key)
        self._last_seen[key] = now
        return previous is not None and now - previous < DUPLICATE_SECONDS

    @staticmethod
    def _credential(event: CanonicalEvent) -> Optional[str]:
        if event.event_type is EventType.KERBEROS_SERVICE_TICKET and event.outcome is Outcome.SUCCESS:
            return f"spn:{(event.resource or event.account or '').lower()}"
        used = event.event_type in LOGINS and event.outcome is Outcome.SUCCESS
        if event.account and (used or event.is_honeytoken):
            return f"account:{event.account.lower()}"
        return None

    def observe(self, events: Iterable[CanonicalEvent], state: ControllerState) -> np.ndarray:
        """Add one window of events (one decision step) and return the observation."""
        actions = succeeded = new_hosts = new_credentials = new_documents = 0
        # only needed within a window: keeps memory bounded on long sessions
        self._last_seen.clear()

        for event in sorted(events, key=lambda e: e.ts):
            if event.event_type in IGNORED or self._is_duplicate(event):
                continue
            actions += 1
            success = event.outcome is Outcome.SUCCESS
            succeeded += success
            host = self._host(event.host)

            seen = {host}
            if event.event_type is EventType.NETWORK_CONNECTION and event.dst_ip:
                seen.add(self._host(str(event.dst_ip)))
            new_hosts += len(seen - self._hosts)
            self._hosts |= seen

            credential = self._credential(event)
            if credential and credential not in self._credentials:
                self._credentials.add(credential)
                new_credentials += 1

            if success and event.event_type in LOGINS and host not in self._owned:
                self._owned.add(host)
                self._lateral_moves += 1

            if event.decoy_id or event.is_honeytoken:
                self._decoy_interactions += 1
                self._detected |= state.monitoring_level > 0
                document = (host, (event.resource or "").lower())
                if success and event.event_type is EventType.FILE_ACCESS and document not in self._documents:
                    self._documents.add(document)
                    new_documents += 1

        self._information_gain += new_hosts + new_credentials + new_documents
        return np.clip(build_observation(
            turn_action_count=actions,
            turn_successful_actions=succeeded,
            turn_new_nodes=new_hosts,
            turn_new_credentials=new_credentials,
            episode_lateral_moves=self._lateral_moves,
            episode_decoy_interactions=self._decoy_interactions,
            episode_information_gain=self._information_gain,
            episode_detection=self._detected,
            previous_action=state.previous_action,
            owned_nodes=1 + len(self._owned),  # the simulator's attacker starts with one node
            total_nodes=self.total_nodes,
            exposed_decoys=state.exposed_decoys,
            decoy_pool_size=self.decoy_pool_size,
            monitoring_level=state.monitoring_level,
            max_monitoring_level=MAX_MONITORING_LEVEL,
            last_action_success=state.last_action_success,
        ), 0.0, 1.0)
