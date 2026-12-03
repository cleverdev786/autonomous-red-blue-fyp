"""B11 job records carry fixture data only."""

from typing import Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict

from schemas.common import Identifier


class BlueFixtureJobRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    subject: Identifier
    input_version: Identifier = "1"


class BlueFixtureJob(BlueFixtureJobRequest):
    operation_id: UUID
    session_id: UUID
    state: Literal["queued", "leased", "completed", "cancelled", "expired"]
    lease_id: UUID | None
    lease_expires_at: AwareDatetime | None
