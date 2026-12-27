"""Strict request and response schemas for the ToolFence API."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import ConfigDict, Field

from toolfence.core.enums import Decision, Severity, SignalSource
from toolfence.core.models import CoreModel


class GatewayRequest(CoreModel):
    """Agent-submitted action request.

    Agent identity is deliberately excluded.
    The gateway derives identity from authenticated credentials.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        validate_assignment=True,
    )

    tool_name: str = Field(min_length=1, max_length=128)
    action: str = Field(min_length=1, max_length=256)
    parameters: dict[str, Any] = Field(default_factory=dict)


class GatewayRiskSignal(CoreModel):
    """Public representation of a detected security signal."""

    source: SignalSource
    severity: Severity
    score: int = Field(ge=0, le=100)
    description: str = Field(min_length=1, max_length=1000)


class GatewayDecision(CoreModel):
    """Public representation of a ToolFence security decision."""

    request_id: UUID
    decision: Decision
    risk_score: int = Field(ge=0, le=100)
    requires_approval: bool
    reasons: tuple[str, ...]
    signals: tuple[GatewayRiskSignal, ...]
    policy_version: str
    evaluated_at: datetime
