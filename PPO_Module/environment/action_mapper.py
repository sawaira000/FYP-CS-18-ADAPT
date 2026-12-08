"""Mapping of the six ADAPT deception actions onto the simulation.

Layer classification (see docs/environment.md):

- Action 0 (maintain) is a genuine no-op.
- Action 1 (expose_new_decoy) activates native simulator machinery: a
  leak vulnerability is injected into the live environment's global
  vulnerability library, so the attacker discovers the decoy through the
  simulator's regular `LeakedNodesId` processing.
- Actions 2-4 mutate decoy node state (fake credentials, planted
  documents, decoy service port) directly on the native `model.NodeInfo`
  objects of the live environment.
- Action 5 (increase_monitoring) is an ADAPT-side abstraction: monitoring
  level influences the detection logic in the reward/observation layer,
  because CyberBattleSim has no native defender telemetry of this kind.

Every operation is confined to the in-memory simulation. No real server,
credential or decoy resource is ever modified.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import List, Optional

from cyberbattle.simulation import model as m

from environment.cyberbattle_adapter import CyberBattleAdapter

LOGGER = logging.getLogger(__name__)

MAINTAIN_DECEPTION = 0
EXPOSE_NEW_DECOY = 1
ROTATE_FAKE_CREDENTIALS = 2
UPDATE_FAKE_DOCUMENTS = 3
CHANGE_DECOY_SERVICE = 4
INCREASE_MONITORING = 5

ACTION_NAMES = {
    MAINTAIN_DECEPTION: "maintain_deception",
    EXPOSE_NEW_DECOY: "expose_new_decoy",
    ROTATE_FAKE_CREDENTIALS: "rotate_fake_credentials",
    UPDATE_FAKE_DOCUMENTS: "update_fake_documents",
    CHANGE_DECOY_SERVICE: "change_decoy_service",
    INCREASE_MONITORING: "increase_monitoring",
}

MAX_MONITORING_LEVEL = 3


@dataclass
class DeceptionActionOutcome:
    """Result of applying one ADAPT action."""

    action_id: int
    action_name: str
    success: bool
    reason: str
    details: dict


class DeceptionActionMapper:
    """Applies ADAPT deception actions to the simulated environment."""

    def __init__(self, adapter: CyberBattleAdapter):
        self.adapter = adapter
        self.monitoring_level = 0
        self._rotation_count = 0
        # Current fake credential accepted by each exposed decoy, by decoy ID
        self._fake_creds: dict = {}

    def _initial_fake_credential(self, decoy_id: str) -> str:
        # Naming convention from environment/adapt_scenario.py
        index = int(decoy_id.rsplit("_", 1)[1])
        return f"adapt_fake_cred_{index}"

    # ------------------------------------------------------------------

    def reset(self) -> None:
        self.monitoring_level = 0
        self._rotation_count = 0
        self._fake_creds = {}

    def _exposed_decoy_ids(self) -> List[str]:
        return [
            self.adapter.decoy_ids[i]
            for i in sorted(self.adapter.exposed_decoys)
        ]

    def _decoy_node(self, decoy_id: str) -> Optional[m.NodeInfo]:
        return self.adapter.environment.get_node(decoy_id)

    # ------------------------------------------------------------------
    # Action implementations
    # ------------------------------------------------------------------

    def maintain_deception(self) -> DeceptionActionOutcome:
        """Keep the current deception configuration unchanged."""
        return DeceptionActionOutcome(
            action_id=MAINTAIN_DECEPTION,
            action_name=ACTION_NAMES[MAINTAIN_DECEPTION],
            success=True,
            reason="configuration maintained",
            details={},
        )

    def expose_new_decoy(self) -> DeceptionActionOutcome:
        """Expose the next decoy from the pool to the attacker."""
        already = len(self.adapter.exposed_decoys)
        pool_size = len(self.adapter.decoy_ids)

        if already >= pool_size:
            return DeceptionActionOutcome(
                action_id=EXPOSE_NEW_DECOY,
                action_name=ACTION_NAMES[EXPOSE_NEW_DECOY],
                success=False,
                reason=f"decoy pool exhausted ({pool_size} decoys already exposed)",
                details={},
            )

        ok = self.adapter.expose_decoy(already)
        if not ok:  # pragma: no cover - defensive
            return DeceptionActionOutcome(
                action_id=EXPOSE_NEW_DECOY,
                action_name=ACTION_NAMES[EXPOSE_NEW_DECOY],
                success=False,
                reason="exposure rejected by adapter",
                details={},
            )

        LOGGER.info("Exposed decoy %d (%s)", already, self.adapter.decoy_ids[already])
        decoy_id = self.adapter.decoy_ids[already]
        self._fake_creds[decoy_id] = self._initial_fake_credential(decoy_id)
        return DeceptionActionOutcome(
            action_id=EXPOSE_NEW_DECOY,
            action_name=ACTION_NAMES[EXPOSE_NEW_DECOY],
            success=True,
            reason=f"decoy {already} exposed and discoverable",
            details={"decoy_id": self.adapter.decoy_ids[already]},
        )

    def rotate_fake_credentials(self) -> DeceptionActionOutcome:
        """Issue fresh fake credentials on every exposed decoy.

        Native effect: the decoy services stop accepting the previous fake
        credential (an attacker holding it now fails `connect` with the
        native WRONG_PASSWORD outcome) and the decoy's share-scan
        vulnerability leaks the new credential instead.
        """
        decoy_ids = self._exposed_decoy_ids()
        if not decoy_ids:
            return self._failure(ROTATE_FAKE_CREDENTIALS, "no decoy exposed")

        self._rotation_count += 1
        for decoy_id in decoy_ids:
            node = self._decoy_node(decoy_id)
            if node is None:
                continue
            new_credential = f"rotated_cred_{self._rotation_count}_{decoy_id}"
            self._fake_creds[decoy_id] = new_credential
            primary_port = node.services[0].name if node.services else "HTTPS"
            for service in node.services:
                service.allowedCredentials = [new_credential]
            node.vulnerabilities["ScanDecoyShare"] = node.vulnerabilities[
                "ScanDecoyShare"
            ]._replace(
                outcome=m.LeakedCredentials(
                    credentials=[
                        m.CachedCredential(
                            node=decoy_id,
                            port=primary_port,
                            credential=new_credential,
                        )
                    ]
                )
            )

        LOGGER.info("Rotated fake credentials (%d decoys)", len(decoy_ids))
        return DeceptionActionOutcome(
            action_id=ROTATE_FAKE_CREDENTIALS,
            action_name=ACTION_NAMES[ROTATE_FAKE_CREDENTIALS],
            success=True,
            reason="fake credentials rotated on exposed decoys",
            details={"decoys": decoy_ids, "rotation": self._rotation_count},
        )

    def update_fake_documents(self) -> DeceptionActionOutcome:
        """Plant a fresh fake document on every exposed decoy.

        Native effect: a new remote vulnerability (`DecoyDoc{index}`,
        identifier registered at scenario build) with a `CustomerData`
        outcome is added to the decoy nodes; the attacker reading it is
        reported through the native `customer_data_found` observation
        field.
        """
        decoy_ids = self._exposed_decoy_ids()
        if not decoy_ids:
            return self._failure(UPDATE_FAKE_DOCUMENTS, "no decoy exposed")

        self._rotation_count += 1
        doc_id = f"fakedoc_v{self._rotation_count}"
        for index, decoy_id in enumerate(decoy_ids):
            node = self._decoy_node(decoy_id)
            if node is None:
                continue
            vuln_key = f"DecoyDoc{index}"
            node.vulnerabilities[vuln_key] = m.VulnerabilityInfo(
                description=f"Planted fake document {doc_id} (ADAPT decoy content)",
                type=m.VulnerabilityType.REMOTE,
                outcome=m.CustomerData(),
                reward_string="Attacker opened an updated fake document",
                cost=1.0,
            )
            node.value = min(100, node.value + 5)

        LOGGER.info("Updated fake documents (%s)", doc_id)
        return DeceptionActionOutcome(
            action_id=UPDATE_FAKE_DOCUMENTS,
            action_name=ACTION_NAMES[UPDATE_FAKE_DOCUMENTS],
            success=True,
            reason=f"fake documents updated to {doc_id}",
            details={"document": doc_id, "decoys": decoy_ids},
        )

    def change_decoy_service(self) -> DeceptionActionOutcome:
        """Switch the primary decoy service between ports.

        Native effect: the decoy's first listening service changes port
        (HTTPS <-> SSH). An attacker attempting the previous port now gets
        the native `SCANNING_UNOPEN_PORT` outcome, and the leaked decoy
        credential must be used on the new port.
        """
        decoy_ids = self._exposed_decoy_ids()
        if not decoy_ids:
            return self._failure(CHANGE_DECOY_SERVICE, "no decoy exposed")

        for decoy_id in decoy_ids:
            node = self._decoy_node(decoy_id)
            if node is None or not node.services:
                continue
            primary = node.services[0]
            new_port = "SSH" if primary.name == "HTTPS" else "HTTPS"
            primary.name = new_port
            # keep the credential leak pointing at the new port
            node.vulnerabilities["ScanDecoyShare"] = node.vulnerabilities[
                "ScanDecoyShare"
            ]._replace(
                outcome=m.LeakedCredentials(
                    credentials=[
                        m.CachedCredential(
                            node=decoy_id,
                            port=new_port,
                            credential=self._fake_creds.get(
                                decoy_id, self._initial_fake_credential(decoy_id)
                            ),
                        )
                    ]
                )
            )

        LOGGER.info("Changed decoy services (%d decoys)", len(decoy_ids))
        return DeceptionActionOutcome(
            action_id=CHANGE_DECOY_SERVICE,
            action_name=ACTION_NAMES[CHANGE_DECOY_SERVICE],
            success=True,
            reason="decoy service ports switched",
            details={"decoys": decoy_ids},
        )

    def increase_monitoring(self) -> DeceptionActionOutcome:
        """Raise the ADAPT monitoring level (simulation abstraction)."""
        if self.monitoring_level >= MAX_MONITORING_LEVEL:
            return self._failure(
                INCREASE_MONITORING, "monitoring already at maximum"
            )
        self.monitoring_level += 1
        LOGGER.info("Monitoring level raised to %d", self.monitoring_level)
        return DeceptionActionOutcome(
            action_id=INCREASE_MONITORING,
            action_name=ACTION_NAMES[INCREASE_MONITORING],
            success=True,
            reason=f"monitoring level {self.monitoring_level}",
            details={"monitoring_level": self.monitoring_level},
        )

    # ------------------------------------------------------------------

    def apply(self, action_id: int) -> DeceptionActionOutcome:
        """Apply an ADAPT action by ID. Invalid IDs are rejected."""
        handlers = {
            MAINTAIN_DECEPTION: self.maintain_deception,
            EXPOSE_NEW_DECOY: self.expose_new_decoy,
            ROTATE_FAKE_CREDENTIALS: self.rotate_fake_credentials,
            UPDATE_FAKE_DOCUMENTS: self.update_fake_documents,
            CHANGE_DECOY_SERVICE: self.change_decoy_service,
            INCREASE_MONITORING: self.increase_monitoring,
        }
        if action_id not in handlers:
            return DeceptionActionOutcome(
                action_id=action_id,
                action_name="invalid",
                success=False,
                reason=f"unknown action id {action_id}",
                details={},
            )
        return handlers[action_id]()

    def _failure(self, action_id: int, reason: str) -> DeceptionActionOutcome:
        LOGGER.warning("ADAPT action %s failed: %s", ACTION_NAMES[action_id], reason)
        return DeceptionActionOutcome(
            action_id=action_id,
            action_name=ACTION_NAMES[action_id],
            success=False,
            reason=reason,
            details={},
        )
