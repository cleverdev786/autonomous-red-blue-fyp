"""B10 authorization records for the offline Blue fixture."""

from typing import Annotated, Literal
from uuid import UUID

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StringConstraints,
    field_validator,
)

from schemas.common import Identifier


class BlueFixtureScope(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    target_id: Literal["blue-fixture"]
    source_snapshot: Literal["blue-fixture-v1"]
    mode: Literal["manual", "autonomous"]
    expires_at: AwareDatetime


class CreateBlueFixtureSession(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: Identifier
    confirmed: StrictBool
    scope: BlueFixtureScope


class BlueFixtureSession(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    session_id: UUID
    operator: str
    scope: BlueFixtureScope
    fixture_only: Literal[True] = True
    revision: Literal[1] = 1


class BlueFixtureCommand(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    action: Literal["check_scope", "revoke"]
    expected_revision: int | None = Field(default=None, strict=True, ge=1)


class BlueFixtureSessionStatus(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    session: BlueFixtureSession
    status: Literal["active", "expired", "revoked"]
    revision: Literal[1, 2]


FixturePatchDigest = Annotated[str, StringConstraints(strict=True, pattern=r"^[0-9a-f]{64}$")]
FixtureRejectionReason = Annotated[
    str, StringConstraints(strict=True, strip_whitespace=True, min_length=1, max_length=300)
]


class RejectBlueFixtureCandidate(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    patch_sha256: FixturePatchDigest
    expected_revision: int = Field(strict=True, ge=1)
    reason: FixtureRejectionReason

    @field_validator("reason")
    @classmethod
    def validate_reason(cls, reason: str) -> str:
        if any(not char.isprintable() and char not in "\n\t" for char in reason):
            raise ValueError("Unsupported characters in rejection reason.")
        return reason


class BlueFixtureRejection(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    patch_sha256: FixturePatchDigest
    reason: FixtureRejectionReason
    rejected_at: AwareDatetime
