from uuid import uuid4

import pytest
from pydantic import ValidationError

from toolfence.core.enums import (
    Decision,
    Severity,
    SignalSource,
)
from toolfence.core.models import (
    ActionRequest,
    RiskSignal,
    SecurityDecision,
)


def test_action_request_creation():
    request = ActionRequest(
        agent_id="agent_001",
        tool_name="file_manager",
        action="read_file",
    )

    assert request.agent_id == "agent_001"
    assert request.tool_name == "file_manager"
    assert request.action == "read_file"
    assert request.request_id is not None


def test_action_request_rejects_empty_agent_id():
    with pytest.raises(ValidationError):
        ActionRequest(
            agent_id="",
            tool_name="file_manager",
            action="read_file",
        )


def test_action_request_generates_unique_ids():
    first = ActionRequest(
        agent_id="agent_001",
        tool_name="file_manager",
        action="read_file",
    )

    second = ActionRequest(
        agent_id="agent_001",
        tool_name="file_manager",
        action="read_file",
    )

    assert first.request_id != second.request_id


def test_risk_signal_creation():
    signal = RiskSignal(
        source=SignalSource.POLICY,
        severity=Severity.HIGH,
        score=85,
        description="Unauthorized access attempt.",
    )

    assert signal.score == 85
    assert signal.severity == Severity.HIGH


def test_risk_signal_rejects_invalid_score():
    with pytest.raises(ValidationError):
        RiskSignal(
            source=SignalSource.POLICY,
            severity=Severity.HIGH,
            score=150,
            description="Invalid risk score.",
        )


def test_security_decision_creation():
    request_id = uuid4()

    result = SecurityDecision(
        request_id=request_id,
        decision=Decision.ALLOW,
        risk_score=10,
    )

    assert result.decision == Decision.ALLOW
    assert result.risk_score == 10


def test_review_requires_approval():
    with pytest.raises(ValidationError):
        SecurityDecision(
            request_id=uuid4(),
            decision=Decision.REVIEW,
            risk_score=60,
        )


def test_review_with_approval_is_valid():
    result = SecurityDecision(
        request_id=uuid4(),
        decision=Decision.REVIEW,
        risk_score=60,
        requires_approval=True,
    )

    assert result.requires_approval is True


def test_block_cannot_require_approval():
    with pytest.raises(ValidationError):
        SecurityDecision(
            request_id=uuid4(),
            decision=Decision.BLOCK,
            risk_score=95,
            requires_approval=True,
        )


def test_security_decision_is_immutable():
    result = SecurityDecision(
        request_id=uuid4(),
        decision=Decision.ALLOW,
        risk_score=10,
    )

    with pytest.raises(ValidationError):
        result.risk_score = 100
