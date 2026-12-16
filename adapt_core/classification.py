"""Classification: LightGBM's answer for one time window (docs/data-contracts.md §2.3)."""

from __future__ import annotations

import math
import uuid
from datetime import datetime
from typing import Any, Mapping, Optional

from pydantic import Field, model_validator

from ._base import FrozenModel, IdField, Probability, UtcDatetime, text, utc_now
from .enums import AttackPhase, RiskLevel

# Same thresholds as LightGBM_Module/predict.py::risk_level
RISK_MEDIUM = 0.3
RISK_HIGH = 0.6
# predict.py rounds scores to 4 decimals; allow for that at the thresholds and in sums.
_ROUNDING_TOLERANCE = 1e-3
_PROB_SUM_TOLERANCE = 0.01


def risk_level_for(score: float) -> RiskLevel:
    if score >= RISK_HIGH:
        return RiskLevel.HIGH
    if score >= RISK_MEDIUM:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW


class AdAttack(FrozenModel):
    """Result of the Active Directory attack sub-classifier, when present."""

    name: text(64)
    confidence: Probability


class Classification(FrozenModel):
    classification_id: IdField
    session_id: uuid.UUID
    window_start: UtcDatetime
    window_end: UtcDatetime
    phase: AttackPhase
    probabilities: dict[AttackPhase, Probability] = Field(min_length=1)
    confidence: Probability
    risk_score: Probability
    risk_level: RiskLevel
    ad_attack: Optional[AdAttack] = None
    model_version: text(64)
    created_at: UtcDatetime = Field(default_factory=utc_now)

    @model_validator(mode="after")
    def _consistency(self) -> "Classification":
        if self.window_end <= self.window_start:
            raise ValueError("window_end must be later than window_start")

        total = math.fsum(self.probabilities.values())
        if abs(total - 1.0) > _PROB_SUM_TOLERANCE:
            raise ValueError(f"probabilities must sum to 1 (got {total:.4f})")

        if self.phase not in self.probabilities:
            raise ValueError(f"phase {self.phase.value!r} is missing from probabilities")
        p_phase = self.probabilities[self.phase]
        if p_phase + 1e-9 < max(self.probabilities.values()):
            raise ValueError(f"phase {self.phase.value!r} is not the most probable phase")
        if abs(self.confidence - p_phase) > _ROUNDING_TOLERANCE:
            raise ValueError(f"confidence {self.confidence} must equal the probability of phase ({p_phase})")

        allowed = {
            risk_level_for(self.risk_score),
            risk_level_for(max(0.0, self.risk_score - _ROUNDING_TOLERANCE)),
            risk_level_for(min(1.0, self.risk_score + _ROUNDING_TOLERANCE)),
        }
        if self.risk_level not in allowed:
            raise ValueError(
                f"risk_level {self.risk_level.value} does not match risk_score {self.risk_score} "
                f"(LOW < {RISK_MEDIUM} <= MEDIUM < {RISK_HIGH} <= HIGH)"
            )
        return self

    @classmethod
    def from_lightgbm(
        cls,
        result: Mapping[str, Any],
        *,
        session_id: uuid.UUID,
        window_start: datetime,
        window_end: datetime,
        model_version: str = "unknown",
    ) -> "Classification":
        """Build from the dict returned by ``ADAPTPredictor.classify`` / ``predict_events``.

        Extra keys in ``result`` (``ppo_observation``, ``behaviour``, ...) are ignored here.
        """
        ad = None
        if result.get("ad_attack"):
            ad = AdAttack(name=result["ad_attack"], confidence=result.get("ad_attack_confidence", 0.0))
        return cls(
            session_id=session_id,
            window_start=window_start,
            window_end=window_end,
            phase=result["attack_phase_name"],
            probabilities=result["probabilities"],
            confidence=result["confidence"],
            risk_score=result["risk_score"],
            risk_level=result["risk_level"],
            ad_attack=ad,
            model_version=model_version,
        )
