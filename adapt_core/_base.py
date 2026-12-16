"""Common building blocks for every ADAPT data contract.

Rules (see docs/data-contracts.md §1):
- unknown fields are rejected (``extra="forbid"``);
- every model carries ``schema_version``;
- timestamps must be timezone-aware and are converted to UTC;
- records of something that happened are immutable (``FrozenModel``).
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from typing import Annotated, Literal

from pydantic import AfterValidator, AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints

SCHEMA_VERSION = "1.1"  # 1.1 (M2): AttackPhase.PRIVILEGE_ESCALATION added

# Reserved, non-routable suffixes. Generated credentials and fake domains must use
# one of these so they can never belong to a real organisation.
RESERVED_DOMAIN_SUFFIXES: tuple[str, ...] = (".lab", ".local", ".test", ".example", ".invalid")

_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def _to_utc(value: datetime) -> datetime:
    return value.astimezone(timezone.utc)


UtcDatetime = Annotated[AwareDatetime, AfterValidator(_to_utc)]
"""A timezone-aware datetime, normalised to UTC. Naive datetimes are rejected."""


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def new_id() -> uuid.UUID:
    return uuid.uuid4()


IdField = Annotated[uuid.UUID, Field(default_factory=new_id)]

Probability = Annotated[float, Field(ge=0.0, le=1.0)]


def text(max_length: int, min_length: int = 1) -> type[str]:
    """Stripped string with length limits."""
    return Annotated[str, StringConstraints(strip_whitespace=True, min_length=min_length, max_length=max_length)]


def is_reserved_domain(domain: str) -> bool:
    """True if ``domain`` is a syntactically valid name ending in a reserved lab suffix."""
    d = domain.strip().lower()
    return bool(_DOMAIN_RE.match(d)) and d.endswith(RESERVED_DOMAIN_SUFFIXES)


def _check_reserved_domain(value: str) -> str:
    value = value.strip().lower()
    if not is_reserved_domain(value):
        raise ValueError(
            f"domain {value!r} must be a valid name ending in one of {', '.join(RESERVED_DOMAIN_SUFFIXES)} "
            "(fake domains must never be real ones)"
        )
    return value


ReservedDomain = Annotated[str, AfterValidator(_check_reserved_domain)]


class AdaptModel(BaseModel):
    """Base for all contracts: strict about unknown fields, validates on assignment."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, validate_assignment=True)

    schema_version: Literal["1.0", "1.1"] = SCHEMA_VERSION  # 1.0 records stay readable


class FrozenModel(AdaptModel):
    """Immutable record. Use ``model_copy(update=...)`` to derive a changed copy."""

    model_config = ConfigDict(frozen=True)
