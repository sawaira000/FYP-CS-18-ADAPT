"""Alert: something the dashboard must show (docs/data-contracts.md §2.6)."""

from __future__ import annotations

import uuid
from typing import Optional

from pydantic import Field, model_validator

from ._base import AdaptModel, IdField, UtcDatetime, text, utc_now
from .enums import AlertType, Severity


class Alert(AdaptModel):
    """Mutable only so ``acknowledged`` can be set by the dashboard."""

    alert_id: IdField
    alert_type: AlertType
    severity: Severity
    title: text(200)
    message: text(2000)
    session_id: Optional[uuid.UUID] = None
    classification_id: Optional[uuid.UUID] = None
    decision_id: Optional[uuid.UUID] = None
    created_at: UtcDatetime = Field(default_factory=utc_now)
    acknowledged: bool = False

    @model_validator(mode="after")
    def _honeytoken_severity(self) -> "Alert":
        if self.alert_type is AlertType.HONEYTOKEN_USED and self.severity not in (Severity.HIGH, Severity.CRITICAL):
            raise ValueError("honeytoken_used alerts must have severity 'high' or 'critical'")
        return self
