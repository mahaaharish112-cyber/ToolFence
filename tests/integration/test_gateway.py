"""Integration tests for the ToolFence HTTP gateway."""

from __future__ import annotations

import secrets
from collections.abc import Generator
from typing import Any

import pytest
from fastapi.testclient import TestClient

from toolfence.core.enums import Decision
from toolfence.core.models import SecurityDecision
from toolfence.gateway.app import create_app


class FakeEvaluator:
    """Controlled evaluator for gateway integration tests."""

    def __init__(self) -> None:
        self.received_requests: list[Any] = []
        self.should_fail = False

    def evaluate(self, request: Any) -> SecurityDecision:
        """Record and evaluate a test request."""

        self.received_requests.append(request)

        if self.should_fail:
            raise RuntimeError("Simulated evaluator failure.")

        return SecurityDecision(
            request_id=request.request_id,
            decision=Decision.ALLOW,
            risk_score=0,
            requires_approval=False,
            reasons=("Test evaluation passed.",),
            signals=(),
        )


@pytest.fixture
def gateway() -> Generator[
    tuple[TestClient, FakeEvaluator, str],
    None,
    None,
]:
    """Create an isolated gateway test environment."""

    api_key = secrets.token_urlsafe(32)
    evaluator = FakeEvaluator()

    app = create_app(
        evaluator=evaluator,
        credentials={
            api_key: "test_agent",
        },
    )

    with TestClient(app) as client:
        yield client, evaluator, api_key


def test_health_endpoint(gateway: tuple) -> None:
    client, _, _ = gateway

    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_missing_credentials_rejected(gateway: tuple) -> None:
    client, evaluator, _ = gateway

    response = client.post(
        "/api/v1/evaluate",
        json={
            "tool_name": "calculator",
            "action": "calculate",
        },
    )

    assert response.status_code == 401
    assert evaluator.received_requests == []


def test_invalid_credentials_rejected(gateway: tuple) -> None:
    client, evaluator, _ = gateway

    response = client.post(
        "/api/v1/evaluate",
        headers={
            "X-ToolFence-API-Key": "invalid",
        },
        json={
            "tool_name": "calculator",
            "action": "calculate",
        },
    )

    assert response.status_code == 401
    assert evaluator.received_requests == []


def test_authenticated_evaluation(gateway: tuple) -> None:
    client, evaluator, api_key = gateway

    response = client.post(
        "/api/v1/evaluate",
        headers={
            "X-ToolFence-API-Key": api_key,
        },
        json={
            "tool_name": "calculator",
            "action": "calculate",
            "parameters": {
                "expression": "25 + 75",
            },
        },
    )

    assert response.status_code == 200

    result = response.json()

    assert result["decision"] == "ALLOW"
    assert result["risk_score"] == 0
    assert result["requires_approval"] is False

    assert len(evaluator.received_requests) == 1


def test_authenticated_identity_injected(gateway: tuple) -> None:
    client, evaluator, api_key = gateway

    response = client.post(
        "/api/v1/evaluate",
        headers={
            "X-ToolFence-API-Key": api_key,
        },
        json={
            "tool_name": "calculator",
            "action": "calculate",
        },
    )

    assert response.status_code == 200
    assert evaluator.received_requests[0].agent_id == "test_agent"


def test_client_cannot_override_agent_identity(
    gateway: tuple,
) -> None:
    client, evaluator, api_key = gateway

    response = client.post(
        "/api/v1/evaluate",
        headers={
            "X-ToolFence-API-Key": api_key,
        },
        json={
            "agent_id": "admin",
            "tool_name": "calculator",
            "action": "calculate",
        },
    )

    assert response.status_code == 422
    assert evaluator.received_requests == []


def test_unexpected_request_fields_rejected(
    gateway: tuple,
) -> None:
    client, evaluator, api_key = gateway

    response = client.post(
        "/api/v1/evaluate",
        headers={
            "X-ToolFence-API-Key": api_key,
        },
        json={
            "tool_name": "calculator",
            "action": "calculate",
            "is_admin": True,
        },
    )

    assert response.status_code == 422
    assert evaluator.received_requests == []


def test_evaluator_failure_fails_closed(
    gateway: tuple,
) -> None:
    client, evaluator, api_key = gateway
    evaluator.should_fail = True

    response = client.post(
        "/api/v1/evaluate",
        headers={
            "X-ToolFence-API-Key": api_key,
        },
        json={
            "tool_name": "calculator",
            "action": "calculate",
        },
    )

    assert response.status_code == 503
    assert "not authorized" in response.json()["detail"].lower()


def test_gateway_information_endpoint(gateway: tuple) -> None:
    client, _, _ = gateway

    response = client.get("/api/v1/info")

    assert response.status_code == 200
    assert response.json()["name"] == "ToolFence"


def test_action_request_validation_failure_fails_closed(
    gateway: tuple,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ActionRequest construction errors must not escape the route."""

    import toolfence.gateway.routes as routes

    client, evaluator, api_key = gateway

    def invalid_action_request(**kwargs: Any) -> Any:
        raise ValueError("Simulated request model validation failure.")

    monkeypatch.setattr(
        routes,
        "ActionRequest",
        invalid_action_request,
    )

    response = client.post(
        "/api/v1/evaluate",
        headers={"X-ToolFence-API-Key": api_key},
        json={
            "tool_name": "calculator",
            "action": "calculate",
            "parameters": {},
        },
    )

    assert response.status_code == 503
    assert "not authorized" in response.json()["detail"].lower()
    assert evaluator.received_requests == []
