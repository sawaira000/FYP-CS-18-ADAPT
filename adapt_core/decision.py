"""DeceptionDecision: the action chosen by the PPO policy (docs/data-contracts.md §2.4)."""

from __future__ import annotations

import uuid
from typing import Annotated, Any, Mapping, Optional, Sequence

from pydantic import Field, model_validator

from ._base import FrozenModel, IdField, Probability, UtcDatetime, text, utc_now
from .enums import DecisionStatus, DeceptionAction

# Order must match PPO_Module/environment/observation_builder.py::OBSERVATION_FEATURES
# (checked by tests/core/test_core_crosscheck.py when the PPO module is importable).
OBSERVATION_FEATURES: tuple[str, ...] = (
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
)
OBSERVATION_SIZE = len(OBSERVATION_FEATURES)

Observation = Annotated[list[Probability], Field(min_length=OBSERVATION_SIZE, max_length=OBSERVATION_SIZE)]


class DeceptionDecision(FrozenModel):
    """Status changes are made with ``decision.model_copy(update={"status": ...})``."""

    decision_id: IdField
    session_id: uuid.UUID
    classification_id: Optional[uuid.UUID] = None
    action: DeceptionAction
    action_id: Annotated[int, Field(ge=0, le=len(DeceptionAction) - 1)]
    policy_probability: Probability
    observation: Observation
    deterministic: bool = True
    model_version: text(64)
    target_decoy: Optional[text(64)] = None
    status: DecisionStatus = DecisionStatus.PENDING
    decided_at: UtcDatetime = Field(default_factory=utc_now)

    @model_validator(mode="before")
    @classmethod
    def _fill_action_id(cls, data: Any) -> Any:
        if isinstance(data, dict) and data.get("action_id") is None and data.get("action") is not None:
            try:
                data = {**data, "action_id": DeceptionAction(data["action"]).action_id}
            except ValueError:
                pass  # invalid action name: let field validation report it
        return data

    @model_validator(mode="after")
    def _action_matches_id(self) -> "DeceptionDecision":
        if self.action.action_id != self.action_id:
            raise ValueError(
                f"action_id {self.action_id} does not match action {self.action.value!r} "
                f"(expected {self.action.action_id})"
            )
        return self

    @classmethod
    def from_policy(
        cls,
        result: Mapping[str, Any],
        observation: Sequence[float],
        *,
        session_id: uuid.UUID,
        classification_id: Optional[uuid.UUID] = None,
        target_decoy: Optional[str] = None,
    ) -> "DeceptionDecision":
        """Build from the dict returned by ``ADAPTPolicy.decide``."""
        meta = result.get("metadata") or {}
        return cls(
            session_id=session_id,
            classification_id=classification_id,
            action=result["action_name"],
            action_id=result["action_id"],
            policy_probability=result["policy_probability"],
            observation=[float(v) for v in observation],
            deterministic=bool(meta.get("deterministic", True)),
            model_version=str(result.get("model_version", "unknown")),
            target_decoy=target_decoy,
        )
