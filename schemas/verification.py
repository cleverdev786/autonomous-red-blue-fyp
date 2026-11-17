"""Policy decisions and fixed lab functional-check results."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, model_validator

from schemas.common import Identifier, NonEmptyText, PolicyReasonCode


class PolicyDecision(BaseModel):
    """Structured authorization result produced before a sensitive operation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    allowed: bool
    reason_code: PolicyReasonCode
    message: NonEmptyText

    @model_validator(mode="after")
    def reason_matches_decision(self) -> PolicyDecision:
        if self.allowed and self.reason_code != PolicyReasonCode.ALLOWED:
            raise ValueError("allowed policy decision must use reason_code='allowed'")
        if not self.allowed and self.reason_code == PolicyReasonCode.ALLOWED:
            raise ValueError("blocked policy decision cannot use reason_code='allowed'")
        return self


class VerificationCheckStatus(str, Enum):
    """Outcome of one fixed normal-behavior verification check."""

    PASSED = "passed"
    FAILED = "failed"
    NOT_RUN = "not_run"


class VerificationCheckResult(BaseModel):
    """Typed observational result for one fixed check inside a verification stage."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    check_id: Identifier
    status: VerificationCheckStatus
    duration_ms: int = Field(ge=0)
    details: NonEmptyText

    @property
    def passed(self) -> bool:
        return self.status == VerificationCheckStatus.PASSED
