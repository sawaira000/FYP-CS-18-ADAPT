"""OrgProfile: the fictional company the deception network imitates (FR-01, docs/data-contracts.md §2.7)."""

from __future__ import annotations

import string
from pathlib import Path
from typing import Annotated, Union

import yaml
from pydantic import Field, StringConstraints, field_validator, model_validator

from ._base import AdaptModel, ReservedDomain, text
from .enums import AssetType

USER_PLACEHOLDERS = frozenset({"first", "last", "first_initial", "last_initial"})
HOST_PLACEHOLDERS = frozenset({"dept", "type", "nn"})
_SAMPLE_USER = {"first": "ayesha", "last": "khan", "first_initial": "a", "last_initial": "k"}
_SAMPLE_HOST = {"dept": "FIN", "type": "WS", "nn": 7}

DeptCode = Annotated[str, StringConstraints(pattern=r"^[A-Z]{2,6}$")]
NetbiosName = Annotated[str, StringConstraints(pattern=r"^[A-Z0-9]{1,15}$")]
DecoyId = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{1,31}$")]
Hostname = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9-]{0,14}$")]  # NetBIOS limit
AccountPrefix = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,15}$")]


def _check_format(fmt: str, allowed: frozenset[str], sample: dict, what: str) -> str:
    try:
        fields = {name for _, name, _, _ in string.Formatter().parse(fmt) if name is not None}
    except ValueError as exc:
        raise ValueError(f"{what} {fmt!r} is not a valid format string: {exc}") from exc
    if not fields:
        raise ValueError(f"{what} {fmt!r} must contain at least one placeholder from {sorted(allowed)}")
    unknown = fields - allowed
    if unknown:
        raise ValueError(f"{what} uses unknown placeholder(s) {sorted(unknown)}; allowed: {sorted(allowed)}")
    try:
        fmt.format(**sample)
    except (ValueError, KeyError, IndexError) as exc:
        raise ValueError(f"{what} {fmt!r} cannot be formatted: {exc}") from exc
    return fmt


class Department(AdaptModel):
    name: text(100)
    code: DeptCode
    headcount: Annotated[int, Field(ge=1, le=500)]


class NamingRules(AdaptModel):
    user_format: text(64) = "{first}.{last}"
    host_format: text(64) = "{dept}-{type}-{nn:02d}"
    service_account_prefix: AccountPrefix = "svc_"

    @field_validator("user_format")
    @classmethod
    def _user_format(cls, v: str) -> str:
        return _check_format(v, USER_PLACEHOLDERS, _SAMPLE_USER, "user_format")

    @field_validator("host_format")
    @classmethod
    def _host_format(cls, v: str) -> str:
        return _check_format(v, HOST_PLACEHOLDERS, _SAMPLE_HOST, "host_format")


class DecoyService(AdaptModel):
    name: Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_-]{0,31}$")]
    port: Annotated[int, Field(ge=1, le=65535)]


class Decoy(AdaptModel):
    decoy_id: DecoyId
    asset_type: AssetType
    hostname: Hostname
    services: list[DecoyService] = Field(default_factory=list, max_length=20)


class HoneytokenSettings(AdaptModel):
    fake_users: Annotated[int, Field(ge=0, le=500)] = 25
    spn_accounts: Annotated[int, Field(ge=0, le=50)] = 3
    gpp_password_lure: bool = True
    documents_per_share: Annotated[int, Field(ge=0, le=100)] = 10


class OrgProfile(AdaptModel):
    org_name: text(120)
    domain: ReservedDomain
    netbios_name: NetbiosName
    industry: text(80)
    country: text(80)
    departments: list[Department] = Field(min_length=1, max_length=20)
    naming: NamingRules = Field(default_factory=NamingRules)
    asset_types: list[AssetType] = Field(min_length=1)
    decoys: list[Decoy] = Field(default_factory=list, max_length=50)
    honeytokens: HoneytokenSettings = Field(default_factory=HoneytokenSettings)

    @model_validator(mode="after")
    def _uniqueness(self) -> "OrgProfile":
        _no_duplicates([d.code for d in self.departments], "department code")
        _no_duplicates([a.value for a in self.asset_types], "asset type")
        _no_duplicates([d.decoy_id for d in self.decoys], "decoy_id")
        _no_duplicates([d.hostname.upper() for d in self.decoys], "decoy hostname")
        allowed = set(self.asset_types)
        for d in self.decoys:
            if d.asset_type not in allowed:
                raise ValueError(
                    f"decoy {d.decoy_id!r} has asset_type {d.asset_type.value!r} not listed in asset_types"
                )
        return self


def _no_duplicates(values: list[str], what: str) -> None:
    seen: set[str] = set()
    dupes = sorted({v for v in values if v in seen or seen.add(v)})
    if dupes:
        raise ValueError(f"duplicate {what}: {', '.join(dupes)}")


def load_org_profile(path: Union[str, Path]) -> OrgProfile:
    """Read and validate an org profile YAML file."""
    p = Path(path)
    with p.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"{p}: expected a mapping at the top level")
    return OrgProfile.model_validate(data)
