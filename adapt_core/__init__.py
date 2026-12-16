"""adapt_core: shared data contracts and utilities for every ADAPT module (Module M1).

See docs/data-contracts.md. Depends only on Pydantic v2 and PyYAML, so it can be imported from the
LightGBM environment (Windows) and the PPO environment (WSL) alike.
"""

from ._base import RESERVED_DOMAIN_SUFFIXES, SCHEMA_VERSION, is_reserved_domain
from .alert import Alert
from .artefact import ArtefactGenerator, GeneratedArtefact, SyntheticCredential
from .classification import AdAttack, Classification, risk_level_for
from .decision import OBSERVATION_FEATURES, OBSERVATION_SIZE, DeceptionDecision
from .enums import (
    AlertType,
    ArtefactKind,
    AssetType,
    AttackPhase,
    DecisionStatus,
    DeceptionAction,
    EventType,
    LogSource,
    Outcome,
    RiskLevel,
    SessionStatus,
    Severity,
)
from .events import CanonicalEvent, Session
from .org_profile import OrgProfile, load_org_profile

__version__ = "0.1.0"

__all__ = [
    "SCHEMA_VERSION",
    "RESERVED_DOMAIN_SUFFIXES",
    "is_reserved_domain",
    "CanonicalEvent",
    "Session",
    "Classification",
    "AdAttack",
    "risk_level_for",
    "DeceptionDecision",
    "OBSERVATION_FEATURES",
    "OBSERVATION_SIZE",
    "GeneratedArtefact",
    "ArtefactGenerator",
    "SyntheticCredential",
    "Alert",
    "OrgProfile",
    "load_org_profile",
    "AlertType",
    "ArtefactKind",
    "AssetType",
    "AttackPhase",
    "DecisionStatus",
    "DeceptionAction",
    "EventType",
    "LogSource",
    "Outcome",
    "RiskLevel",
    "SessionStatus",
    "Severity",
]
