"""CanonicalEvent (one log event in standard form) and Session (events of one attacker)."""

from __future__ import annotations

import uuid
from ipaddress import IPv4Address, IPv6Address
from typing import Annotated, Optional, Union

from pydantic import AfterValidator, Field, StringConstraints, model_validator

from ._base import AdaptModel, FrozenModel, IdField, Probability, UtcDatetime, text
from .enums import AttackPhase, EventType, LogSource, Outcome, SessionStatus

IPAddress = Union[IPv4Address, IPv6Address]

Host = text(255)
Account = text(256)
NativeId = text(64)
Resource = text(1024)
Command = text(4096)
ShortRef = text(512)
Key = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_.-]{1,64}$")]
AttrValue = Union[bool, int, float, text(1024, min_length=0)]

MAX_ATTRIBUTES = 32


class CanonicalEvent(FrozenModel):
    """One decoy/log event, whatever its original format (docs/data-contracts.md §2.1)."""

    event_id: IdField
    ts: UtcDatetime
    source: LogSource
    host: Host
    event_type: EventType
    outcome: Outcome
    src_ip: Optional[IPAddress] = None
    dst_ip: Optional[IPAddress] = None
    dst_port: Optional[Annotated[int, Field(ge=1, le=65535)]] = None
    account: Optional[Account] = None
    native_event_id: Optional[NativeId] = None
    resource: Optional[Resource] = None
    command: Optional[Command] = None
    decoy_id: Optional[text(64)] = None
    is_honeytoken: bool = False
    session_id: Optional[uuid.UUID] = None
    raw_ref: Optional[ShortRef] = None
    attributes: dict[Key, AttrValue] = Field(default_factory=dict, max_length=MAX_ATTRIBUTES)

    @model_validator(mode="after")
    def _honeytoken_consistency(self) -> "CanonicalEvent":
        if self.event_type is EventType.HONEYTOKEN_USE and not self.is_honeytoken:
            raise ValueError("event_type 'honeytoken_use' requires is_honeytoken=true")
        return self


def _unique(values: list[str]) -> list[str]:
    seen: dict[str, None] = {}
    for v in values:
        seen.setdefault(v, None)
    return list(seen)


UniqueNames = Annotated[list[text(255)], AfterValidator(_unique)]


class Session(AdaptModel):
    """A group of events attributed to the same attacker (docs/data-contracts.md §2.2).

    Mutable: the sessioniser updates it as events arrive. Duplicate list entries are dropped.
    """

    session_id: IdField
    attacker_key: text(300)
    src_ip: Optional[IPAddress] = None
    started_at: UtcDatetime
    last_seen: UtcDatetime
    status: SessionStatus = SessionStatus.ACTIVE
    event_count: Annotated[int, Field(ge=0)] = 0
    hosts: UniqueNames = Field(default_factory=list)
    decoys_touched: UniqueNames = Field(default_factory=list)
    accounts: UniqueNames = Field(default_factory=list)
    current_phase: Optional[AttackPhase] = None
    max_risk: Probability = 0.0

    @model_validator(mode="after")
    def _time_order(self) -> "Session":
        if self.last_seen < self.started_at:
            raise ValueError("last_seen must not be earlier than started_at")
        return self
