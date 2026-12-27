"""Integration tests for the real ToolFence security evaluator and gateway."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from toolfence.core.enums import Decision, Severity, SignalSource
from toolfence.core.evaluator import SecurityEvaluator
from toolfence.gateway.app import create_app
from toolfence.security.permissions import AgentPermissions
from toolfence.security.policy_engine import PolicyEngine

AGENT_ONE_KEY = "agent-one-test-key-" + ("a" * 40)
AGENT_TWO_KEY = "agent-two-test-key-" + ("b" * 40)


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    """Create an isolated workspace for integration tests."""

    root = tmp_path / "workspace"
    root.mkdir()
    return root


@pytest.fixture
def evaluator(workspace: Path) -> SecurityEvaluator:
    """Create the actual evaluator with administrator-defined permissions."""

    permissions = AgentPermissions(
        agent_id="agent-001",
        tool_permissions={
            "calculator": frozenset({"add", "subtract"}),
        },
    )

    policy_engine = PolicyEngine(
        policies={"agent-001": permissions},
        workspace_root=workspace,
    )

    return SecurityEvaluator(policy_engine=policy_engine)


@pytest.fixture
def client(evaluator: SecurityEvaluator) -> TestClient:
    """Create a gateway connected to the real security evaluator."""

    app = create_app(
        evaluator=evaluator,
        credentials={AGENT_ONE_KEY: "agent-001"},
    )

    return TestClient(app)


def evaluate(
    client: TestClient,
    *,
    api_key: str = AGENT_ONE_KEY,
    tool_name: str = "calculator",
    action: str = "add",
    parameters: dict | None = None,
):
    """Submit an authenticated action to the gateway."""

    return client.post(
        "/api/v1/evaluate",
        headers={"X-ToolFence-API-Key": api_key},
        json={
            "tool_name": tool_name,
            "action": action,
            "parameters": parameters or {},
        },
    )


def test_real_evaluator_allows_authorized_action(
    client: TestClient,
) -> None:
    """An authorized, harmless calculator action should be allowed."""

    response = evaluate(
        client,
        tool_name="calculator",
        action="add",
        parameters={"left": 10, "right": 20},
    )

    assert response.status_code == 200

    result = response.json()

    assert result["decision"] == Decision.ALLOW.value
    assert result["risk_score"] < 40
    assert result["requires_approval"] is False
    assert result["signals"] == []


def test_real_evaluator_blocks_unauthorized_tool(
    client: TestClient,
) -> None:
    """A tool absent from the agent's permissions must be blocked."""

    response = evaluate(
        client,
        tool_name="browser",
        action="open",
        parameters={"url": "https://example.com"},
    )

    assert response.status_code == 200

    result = response.json()

    assert result["decision"] == Decision.BLOCK.value
    assert result["risk_score"] == 100
    assert result["requires_approval"] is False

    assert any(
        signal["source"] == SignalSource.POLICY.value
        and signal["severity"] == Severity.CRITICAL.value
        for signal in result["signals"]
    )


def test_real_evaluator_blocks_unauthorized_action(
    client: TestClient,
) -> None:
    """An authorized tool cannot be used for an unauthorized action."""

    response = evaluate(
        client,
        tool_name="calculator",
        action="delete",
    )

    assert response.status_code == 200

    result = response.json()

    assert result["decision"] == Decision.BLOCK.value
    assert result["risk_score"] == 100
    assert result["requires_approval"] is False
    assert result["signals"][0]["source"] == SignalSource.POLICY.value


def test_real_evaluator_blocks_forbidden_command_tool(
    client: TestClient,
) -> None:
    """Forbidden command-execution tools must be blocked by policy."""

    response = evaluate(
        client,
        tool_name="shell",
        action="execute",
        parameters={"command": "echo ToolFence"},
    )

    assert response.status_code == 200

    result = response.json()

    assert result["decision"] == Decision.BLOCK.value
    assert result["risk_score"] == 100
    assert result["signals"][0]["source"] == SignalSource.POLICY.value


def test_gateway_does_not_accept_agent_identity_from_request(
    client: TestClient,
) -> None:
    """A caller must not be able to supply or override its agent identity."""

    response = client.post(
        "/api/v1/evaluate",
        headers={"X-ToolFence-API-Key": AGENT_ONE_KEY},
        json={
            "agent_id": "another-agent",
            "tool_name": "calculator",
            "action": "add",
            "parameters": {"left": 1, "right": 2},
        },
    )

    assert response.status_code == 422


def test_real_evaluator_enforces_multi_agent_permission_isolation(
    workspace: Path,
) -> None:
    """Each authenticated agent must receive only its own permissions."""

    agent_one = AgentPermissions(
        agent_id="agent-001",
        tool_permissions={
            "calculator": frozenset({"add"}),
        },
    )

    agent_two = AgentPermissions(
        agent_id="agent-002",
        tool_permissions={
            "calculator": frozenset({"subtract"}),
        },
    )

    policy_engine = PolicyEngine(
        policies={
            "agent-001": agent_one,
            "agent-002": agent_two,
        },
        workspace_root=workspace,
    )

    evaluator = SecurityEvaluator(policy_engine=policy_engine)

    app = create_app(
        evaluator=evaluator,
        credentials={
            AGENT_ONE_KEY: "agent-001",
            AGENT_TWO_KEY: "agent-002",
        },
    )

    client = TestClient(app)

    # Agent one is authorized to add.
    agent_one_allowed = evaluate(
        client,
        api_key=AGENT_ONE_KEY,
        action="add",
    )

    assert agent_one_allowed.status_code == 200
    assert agent_one_allowed.json()["decision"] == Decision.ALLOW.value

    # Agent one must not inherit agent two's subtract permission.
    agent_one_denied = evaluate(
        client,
        api_key=AGENT_ONE_KEY,
        action="subtract",
    )

    assert agent_one_denied.status_code == 200
    assert agent_one_denied.json()["decision"] == Decision.BLOCK.value

    # Agent two is authorized to subtract.
    agent_two_allowed = evaluate(
        client,
        api_key=AGENT_TWO_KEY,
        action="subtract",
    )

    assert agent_two_allowed.status_code == 200
    assert agent_two_allowed.json()["decision"] == Decision.ALLOW.value

    # Agent two must not inherit agent one's add permission.
    agent_two_denied = evaluate(
        client,
        api_key=AGENT_TWO_KEY,
        action="add",
    )

    assert agent_two_denied.status_code == 200
    assert agent_two_denied.json()["decision"] == Decision.BLOCK.value
