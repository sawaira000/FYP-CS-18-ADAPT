"""Attacker model v2: memory, goals and loss of interest (docs/m3b-plan.md).

Version 1 attackers repeat the same contact with the same decoy for ever, so
a static deception keeps paying. In version 2:

- MEMORY: an attacker does not repeat an identical contact with a decoy.
  Changed content (new document, new credential, moved service) is not identical.
- GOAL: each profile values one kind of lure (GOALS). "random" has none.
- INTEREST: once every decoy the attacker has found has nothing new of the
  wanted kind, decoy contacts become `lost_interest` times as likely, so the
  attacker turns to the real machines. New matching content restores interest.

Simplification: the attacker notices changed content immediately.
Nothing here reads the defender's reward or policy.
"""

from __future__ import annotations

from typing import Iterable, List, Optional, Set, Tuple

from cyberbattle.simulation import model as m

ATTACKER_MODELS = ("v1", "v2")
GOALS = {
    "random": None,
    "credential_harvester": "credential",
    "data_thief": "document",
    "lateral_mover": "service",
}
DEFAULT_LOST_INTEREST = 0.2


def _content(info: m.VulnerabilityInfo) -> str:
    """What the attacker gets. Moving a service does not make an already
    harvested credential new, so the port is left out."""
    if isinstance(info.outcome, m.LeakedCredentials):
        return ",".join(sorted(c.credential for c in info.outcome.credentials))
    return info.description


class AttackerMemory:
    """What ONE attacker has already taken from the decoys."""

    def __init__(self, goal: Optional[str], lost_interest: float = DEFAULT_LOST_INTEREST):
        if not 0.0 <= lost_interest <= 1.0:
            raise ValueError("lost_interest must be between 0 and 1")
        self.goal = goal
        self.lost_interest = lost_interest
        self._taken: Set[Tuple] = set()

    @staticmethod
    def exploit_key(node_id: str, vulnerability_id: str, info: Optional[m.VulnerabilityInfo]) -> Tuple:
        return ("exploit", node_id, vulnerability_id, _content(info) if info else "")

    @staticmethod
    def login_key(node_id: str, service_version: int) -> Tuple:
        return ("login", node_id, service_version)

    @staticmethod
    def attempt_key(node_id: str, port: str, credential: Optional[str], service_version: int) -> Tuple:
        return ("attempt", node_id, port, credential, service_version)

    def remember(self, keys: Iterable[Tuple]) -> None:
        self._taken.update(keys)

    def knows(self, keys: Iterable[Tuple]) -> bool:
        return any(key in self._taken for key in keys)

    def _fresh_lures(self, node_id: str, node: m.NodeInfo, service_version: int) -> bool:
        if self.goal == "service":
            return self.login_key(node_id, service_version) not in self._taken
        kind = m.CustomerData if self.goal == "document" else m.LeakedCredentials
        return any(
            self.exploit_key(node_id, vuln_id, info) not in self._taken
            for vuln_id, info in node.vulnerabilities.items()
            if isinstance(info.outcome, kind)
        )

    def decoy_weight(self, found_decoys: List[Tuple[str, m.NodeInfo, int]]) -> float:
        """Factor for all decoy contacts: 1 while interested, else lost_interest."""
        if self.goal is None or not found_decoys:
            return 1.0
        return 1.0 if any(self._fresh_lures(*decoy) for decoy in found_decoys) else self.lost_interest
