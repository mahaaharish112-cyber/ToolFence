"""Core data models used throughout ToolFence."""

from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from toolfence.core.enums import Decision, Severity, SignalSource


class CoreModel(BaseModel):
    """Base model providing strict validation."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        validate_assignment=True,
    )


class ActionRequest(CoreModel):
    """Represents an action requested by an AI agent."""

    request_id: UUID = Field(default_factory=uuid4)

    agent_id: str = Field(
        min_length=1,
        max_length=128,
    )

    tool_name: str = Field(
        min_length=1,
        max_length=128,
    )

    action: str = Field(
        min_length=1,
        max_length=256,
    )

    parameters: dict[str, Any] = Field(
        default_factory=dict,
    )

    requested_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class RiskSignal(CoreModel):
    """Represents an individual security risk signal."""

    source: SignalSource

    severity: Severity

    score: int = Field(
        ge=0,
        le=100,
    )

    description: str = Field(
        min_length=1,
        max_length=1000,
    )


class SecurityDecision(CoreModel):
    """Represents the final security evaluation result."""

    request_id: UUID

    decision: Decision

    risk_score: int = Field(
        ge=0,
        le=100,
    )

    requires_approval: bool = False

    reasons: tuple[str, ...] = ()

    signals: tuple[RiskSignal, ...] = ()

    policy_version: str = "1.0"

    evaluated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @model_validator(mode="after")
    def validate_decision_consistency(self):
        """Ensure approval requirements match the decision."""

        if self.decision == Decision.REVIEW:
            if not self.requires_approval:
                raise ValueError("REVIEW decisions must require human approval.")

        elif self.requires_approval:
            raise ValueError("Only REVIEW decisions can require human approval.")

        return self
