"""GeneratedArtefact: fake content placed on decoys (docs/data-contracts.md §2.5)."""

from __future__ import annotations

import hashlib
import uuid
from typing import Annotated, Any, Literal, Optional

from pydantic import AfterValidator, Field, StringConstraints, model_validator

from ._base import FrozenModel, IdField, ReservedDomain, UtcDatetime, text, utc_now
from .enums import ArtefactKind

MAX_CONTENT_CHARS = 200_000


def _not_dot_name(value: str) -> str:
    if value in (".", ".."):
        raise ValueError("name must be a file name, not '.' or '..'")
    return value


# A file name or title, never a path.
ArtefactName = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=255, pattern=r"^[^/\\\x00]+$"),
    AfterValidator(_not_dot_name),
]
Marker = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{8,64}$")]
Sha256Hex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


def _new_marker() -> str:
    return f"ht-{uuid.uuid4().hex[:16]}"


def sha256_text(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


class ArtefactGenerator(FrozenModel):
    model: text(100)  # e.g. "llama3:8b-instruct-q4_K_M" or "template"
    prompt_template: Optional[text(100)] = None


class SyntheticCredential(FrozenModel):
    """A fake credential. The domain must be a reserved lab domain."""

    username: text(256)
    secret: text(256)
    domain: ReservedDomain


class GeneratedArtefact(FrozenModel):
    artefact_id: IdField
    kind: ArtefactKind
    name: ArtefactName
    # Kept byte-for-byte (no whitespace stripping) so the hash stays valid.
    content: Annotated[str, StringConstraints(strip_whitespace=False, max_length=MAX_CONTENT_CHARS)]
    content_sha256: Sha256Hex
    target_decoy: text(64)
    honeytoken_marker: Marker = Field(default_factory=_new_marker)
    synthetic: Literal[True] = True
    generator: ArtefactGenerator
    credential: Optional[SyntheticCredential] = None
    created_at: UtcDatetime = Field(default_factory=utc_now)

    @model_validator(mode="before")
    @classmethod
    def _fill_hash(cls, data: Any) -> Any:
        if isinstance(data, dict) and data.get("content_sha256") is None and isinstance(data.get("content"), str):
            data = {**data, "content_sha256": sha256_text(data["content"])}
        return data

    @model_validator(mode="after")
    def _checks(self) -> "GeneratedArtefact":
        if self.content_sha256 != sha256_text(self.content):
            raise ValueError("content_sha256 does not match content (content changed or hash wrong)")
        if self.kind is ArtefactKind.CREDENTIAL and self.credential is None:
            raise ValueError("kind 'credential' requires the credential field")
        if self.kind is not ArtefactKind.CREDENTIAL and self.credential is not None:
            raise ValueError("the credential field is only allowed when kind is 'credential'")
        return self
