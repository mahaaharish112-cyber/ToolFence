"""Unit tests for the ToolFence Python SDK."""

from __future__ import annotations

import json
from uuid import uuid4

import httpx
import pytest

from toolfence.core.enums import Decision
from toolfence.sdk import (
    AuthenticationError,
    ClientClosedError,
    ConfigurationError,
    ProtocolError,
    RequestRejectedError,
    ServiceUnavailableError,
    ToolFenceClient,
    TransportError,
)

API_KEY = "test-api-key-" + ("x" * 40)


def decision_payload() -> dict:
    return {
        "request_id": str(uuid4()),
        "decision": "ALLOW",
        "risk_score": 0,
        "requires_approval": False,
        "reasons": ["Action permitted."],
        "signals": [],
        "policy_version": "1.0",
        "evaluated_at": "2026-12-27T00:00:00Z",
    }


def make_client(handler) -> ToolFenceClient:
    return ToolFenceClient(
        base_url="https://gateway.example",
        api_key=API_KEY,
        transport=httpx.MockTransport(handler),
    )


def test_successful_evaluation() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "POST"
        assert request.url.path == "/api/v1/evaluate"
        assert request.headers["X-ToolFence-API-Key"] == API_KEY

        body = json.loads(request.content)

        assert body["tool_name"] == "demo"
        assert body["action"] == "add"
        assert body["parameters"] == {"left": 20, "right": 22}

        return httpx.Response(200, json=decision_payload())

    with make_client(handler) as client:
        result = client.evaluate(
            tool_name="demo",
            action="add",
            parameters={"left": 20, "right": 22},
        )

    assert result.decision == Decision.ALLOW
    assert result.risk_score == 0


@pytest.mark.parametrize("status", [401, 403])
def test_authentication_errors(status: int) -> None:
    client = make_client(
        lambda request: httpx.Response(status, json={"detail": "Denied"})
    )

    with client:
        with pytest.raises(AuthenticationError):
            client.evaluate(tool_name="demo", action="add")


def test_request_rejected() -> None:
    client = make_client(
        lambda request: httpx.Response(422, json={"detail": "Invalid"})
    )

    with client:
        with pytest.raises(RequestRejectedError):
            client.evaluate(tool_name="demo", action="add")


@pytest.mark.parametrize("status", [500, 502, 503])
def test_service_unavailable(status: int) -> None:
    client = make_client(
        lambda request: httpx.Response(status, json={"detail": "Failure"})
    )

    with client:
        with pytest.raises(ServiceUnavailableError):
            client.evaluate(tool_name="demo", action="add")


def test_unexpected_status() -> None:
    client = make_client(lambda request: httpx.Response(302))

    with client:
        with pytest.raises(ProtocolError):
            client.evaluate(tool_name="demo", action="add")


def test_invalid_response_rejected() -> None:
    client = make_client(lambda request: httpx.Response(200, json={"bad": "data"}))

    with client:
        with pytest.raises(ProtocolError):
            client.evaluate(tool_name="demo", action="add")


def test_transport_failure() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Simulated connection failure")

    client = make_client(handler)

    with client:
        with pytest.raises(TransportError):
            client.evaluate(tool_name="demo", action="add")


def test_invalid_configuration() -> None:
    with pytest.raises(ConfigurationError):
        ToolFenceClient(
            base_url="http://remote.example",
            api_key=API_KEY,
        )

    with pytest.raises(ConfigurationError):
        ToolFenceClient(
            base_url="https://gateway.example",
            api_key="short",
        )

    with pytest.raises(ConfigurationError):
        ToolFenceClient(
            base_url="https://gateway.example",
            api_key=API_KEY,
            timeout=0,
        )


@pytest.mark.parametrize(
    "parameters",
    [
        {"bad": float("nan")},
        {"bad": float("inf")},
        {"bad": object()},
    ],
)
def test_invalid_parameters_rejected(parameters: dict) -> None:
    client = make_client(lambda request: httpx.Response(200, json=decision_payload()))

    with client:
        with pytest.raises(ValueError):
            client.evaluate(
                tool_name="demo",
                action="add",
                parameters=parameters,
            )


def test_oversized_parameters_rejected() -> None:
    client = make_client(lambda request: httpx.Response(200, json=decision_payload()))

    with client:
        with pytest.raises(ValueError):
            client.evaluate(
                tool_name="demo",
                action="add",
                parameters={"value": "x" * 70_000},
            )


def test_closed_client_rejects_requests() -> None:
    client = make_client(lambda request: httpx.Response(200, json=decision_payload()))

    client.close()

    with pytest.raises(ClientClosedError):
        client.evaluate(tool_name="demo", action="add")


def test_client_close_is_idempotent() -> None:
    client = make_client(lambda request: httpx.Response(200, json=decision_payload()))

    client.close()
    client.close()


def test_invalid_tool_and_action_rejected() -> None:
    client = make_client(lambda request: httpx.Response(200, json=decision_payload()))

    with client:
        with pytest.raises(ValueError):
            client.evaluate(tool_name="", action="add")

        with pytest.raises(ValueError):
            client.evaluate(tool_name="demo", action="")


def test_non_string_dictionary_keys_rejected() -> None:
    client = make_client(lambda request: httpx.Response(200, json=decision_payload()))

    with client:
        with pytest.raises(ValueError):
            client.evaluate(
                tool_name="demo",
                action="add",
                parameters={"nested": {1: "invalid"}},
            )


def test_tuple_values_rejected() -> None:
    client = make_client(lambda request: httpx.Response(200, json=decision_payload()))

    with client:
        with pytest.raises(ValueError):
            client.evaluate(
                tool_name="demo",
                action="add",
                parameters={"values": (1, 2, 3)},
            )


def test_bytes_values_rejected() -> None:
    client = make_client(lambda request: httpx.Response(200, json=decision_payload()))

    with client:
        with pytest.raises(ValueError):
            client.evaluate(
                tool_name="demo",
                action="add",
                parameters={"value": b"not-json"},
            )


def test_excessive_nesting_rejected() -> None:
    parameters = {"value": 1}

    for _ in range(21):
        parameters = {"nested": parameters}

    client = make_client(lambda request: httpx.Response(200, json=decision_payload()))

    with client:
        with pytest.raises(ValueError):
            client.evaluate(
                tool_name="demo",
                action="add",
                parameters=parameters,
            )


def test_excessive_node_count_rejected() -> None:
    client = make_client(lambda request: httpx.Response(200, json=decision_payload()))

    with client:
        with pytest.raises(ValueError):
            client.evaluate(
                tool_name="demo",
                action="add",
                parameters={"values": list(range(1_001))},
            )


def test_circular_parameters_rejected() -> None:
    parameters: dict = {}
    parameters["self"] = parameters

    client = make_client(lambda request: httpx.Response(200, json=decision_payload()))

    with client:
        with pytest.raises(ValueError):
            client.evaluate(
                tool_name="demo",
                action="add",
                parameters=parameters,
            )


def test_shared_non_circular_objects_are_allowed() -> None:
    shared = {"value": 42}

    client = make_client(lambda request: httpx.Response(200, json=decision_payload()))

    with client:
        result = client.evaluate(
            tool_name="demo",
            action="add",
            parameters={
                "first": shared,
                "second": shared,
            },
        )

    assert result.decision == Decision.ALLOW


def test_dictionary_keys_count_toward_node_limit() -> None:
    """Dictionary keys must count toward the shared JSON node budget."""

    parameters = {f"key_{index}": index for index in range(500)}

    client = make_client(lambda request: httpx.Response(200, json=decision_payload()))

    with client:
        with pytest.raises(ValueError):
            client.evaluate(
                tool_name="demo",
                action="add",
                parameters=parameters,
            )


def test_builtin_type_subclasses_are_rejected() -> None:
    """Only exact JSON-compatible built-in types are accepted."""

    class CustomString(str):
        pass

    client = make_client(lambda request: httpx.Response(200, json=decision_payload()))

    with client:
        with pytest.raises(ValueError):
            client.evaluate(
                tool_name="demo",
                action="add",
                parameters={"value": CustomString("unexpected")},
            )
