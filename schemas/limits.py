"""Bounded registered HTTP execution budgets."""
from pydantic import BaseModel, ConfigDict, Field


class ExecutionLimits(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    max_attack_attempts: int = Field(default=3, ge=1, le=20)
    max_http_requests: int = Field(default=20, ge=1, le=500)
    max_runtime_seconds: int = Field(default=600, ge=1, le=86_400)
