"""Integration tests connecting the Python SDK to the real FastAPI gateway."""

from __future__ import annotations

import secrets
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from toolfence.core.enums import Decision
from toolfence.core.models import SecurityDecision
from toolfence.gateway.app import create_app
from toolfence.sdk import AuthenticationError, ToolFenceClient


class IntegrationEvaluator:
    """Controlled evaluator that records authenticated requests."""

    def __init__(self) -> None:
        self.requests: list[Any] = []

    def evaluate(self, request: Any) -> SecurityDecision:
        self.requests.append(request)

        return SecurityDecision(
            request_id=request.request_id,
            decision=Decision.ALLOW,
            risk_score=0,
            requires_approval=False,
            reasons=("Integration evaluation passed.",),
            signals=(),
        )


@pytest.fixture
def integration_environment():
    """Create a real gateway and bridge SDK HTTP requests into it."""

    api_key = secrets.token_urlsafe(32)
    evaluator = IntegrationEvaluator()

    app = create_app(
        evaluator=evaluator,
        credentials={api_key: "integration-agent"},
    )

    with TestClient(app) as gateway:

        def bridge(request: httpx.Request) -> httpx.Response:
            response = gateway.request(
                method=request.method,
                url=str(request.url),
                headers=dict(request.headers),
                content=request.content,
            )

            return httpx.Response(
                status_code=response.status_code,
                headers=dict(response.headers),
                content=response.content,
                request=request,
            )

        client = ToolFenceClient(
            base_url="https://gateway.example",
            api_key=api_key,
            transport=httpx.MockTransport(bridge),
        )

        try:
            yield client, evaluator, api_key
        finally:
            client.close()


def test_sdk_evaluates_action_through_real_gateway(
    integration_environment,
) -> None:
    """The SDK should receive a validated decision from the gateway."""

    client, evaluator, _ = integration_environment

    result = client.evaluate(
        tool_name="calculator",
        action="add",
        parameters={"left": 10, "right": 20},
    )

    assert result.decision == Decision.ALLOW
    assert result.risk_score == 0
    assert result.requires_approval is False
    assert len(evaluator.requests) == 1

    recorded = evaluator.requests[0]

    assert recorded.agent_id == "integration-agent"
    assert recorded.tool_name == "calculator"
    assert recorded.action == "add"
    assert recorded.parameters == {"left": 10, "right": 20}


def test_sdk_does_not_send_agent_identity(
    integration_environment,
) -> None:
    """Agent identity must be injected by gateway authentication."""

    client, evaluator, _ = integration_environment

    client.evaluate(
        tool_name="calculator",
        action="add",
        parameters={"left": 1, "right": 2},
    )

    assert len(evaluator.requests) == 1
    assert evaluator.requests[0].agent_id == "integration-agent"


def test_sdk_rejects_invalid_gateway_credentials() -> None:
    """Invalid credentials must be rejected by the actual gateway."""

    evaluator = IntegrationEvaluator()

    app = create_app(
        evaluator=evaluator,
        credentials={
            secrets.token_urlsafe(32): "integration-agent",
        },
    )

    with TestClient(app) as gateway:

        def bridge(request: httpx.Request) -> httpx.Response:
            response = gateway.request(
                method=request.method,
                url=str(request.url),
                headers=dict(request.headers),
                content=request.content,
            )

            return httpx.Response(
                status_code=response.status_code,
                headers=dict(response.headers),
                content=response.content,
                request=request,
            )

        with ToolFenceClient(
            base_url="https://gateway.example",
            api_key=secrets.token_urlsafe(32),
            transport=httpx.MockTransport(bridge),
        ) as client:
            with pytest.raises(AuthenticationError):
                client.evaluate(
                    tool_name="calculator",
                    action="add",
                    parameters={"left": 1, "right": 2},
                )

    assert evaluator.requests == []
