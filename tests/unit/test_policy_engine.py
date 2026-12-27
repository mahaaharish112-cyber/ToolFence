"""Tests for the deterministic security policy engine."""

from pathlib import Path

import pytest

from toolfence.core.models import ActionRequest
from toolfence.security.permissions import AgentPermissions
from toolfence.security.policy_engine import PolicyEngine


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    """Create an isolated test workspace."""

    root = tmp_path / "workspace"
    root.mkdir()

    (root / "documents").mkdir()
    (root / "private").mkdir()

    return root


@pytest.fixture
def permissions(workspace: Path) -> AgentPermissions:
    """Create permissions for a test agent."""

    return AgentPermissions(
        agent_id="agent-001",
        tool_permissions={
            "calculator": frozenset({"add", "subtract"}),
            "filesystem": frozenset({"read", "write"}),
        },
        allowed_paths=(Path("documents"),),
    )


@pytest.fixture
def engine(
    workspace: Path,
    permissions: AgentPermissions,
) -> PolicyEngine:
    """Create a policy engine with trusted test configuration."""

    return PolicyEngine(
        policies={"agent-001": permissions},
        workspace_root=workspace,
        protected_paths=(workspace / "private",),
    )


def make_request(
    *,
    agent_id: str = "agent-001",
    tool_name: str = "calculator",
    action: str = "add",
    parameters: dict | None = None,
) -> ActionRequest:
    """Build a test action request."""

    return ActionRequest(
        agent_id=agent_id,
        tool_name=tool_name,
        action=action,
        parameters=parameters or {},
    )


def test_authorized_tool_and_action_are_allowed(
    engine: PolicyEngine,
) -> None:
    result = engine.evaluate(make_request())

    assert result.allowed is True
    assert "authorized" in result.reason.lower()


def test_unknown_agent_is_denied(
    engine: PolicyEngine,
) -> None:
    result = engine.evaluate(make_request(agent_id="unknown-agent"))

    assert result.allowed is False
    assert "unknown" in result.reason.lower()


def test_unauthorized_tool_is_denied(
    engine: PolicyEngine,
) -> None:
    result = engine.evaluate(make_request(tool_name="browser"))

    assert result.allowed is False
    assert "not authorized" in result.reason.lower()


def test_unauthorized_action_is_denied(
    engine: PolicyEngine,
) -> None:
    result = engine.evaluate(make_request(action="delete"))

    assert result.allowed is False
    assert "not authorized" in result.reason.lower()


@pytest.mark.parametrize(
    "tool_name",
    [
        "shell",
        "terminal",
        "command",
        "bash",
        "powershell",
        "cmd",
        "subprocess",
        "os.system",
    ],
)
def test_arbitrary_command_tools_are_denied(
    engine: PolicyEngine,
    tool_name: str,
) -> None:
    result = engine.evaluate(
        make_request(
            tool_name=tool_name,
            action="execute",
        )
    )

    assert result.allowed is False
    assert "command execution" in result.reason.lower()


def test_authorized_filesystem_path_is_allowed(
    engine: PolicyEngine,
) -> None:
    result = engine.evaluate(
        make_request(
            tool_name="filesystem",
            action="read",
            parameters={"path": "documents/report.txt"},
        )
    )

    assert result.allowed is True


def test_filesystem_path_outside_allowed_directory_is_denied(
    engine: PolicyEngine,
) -> None:
    result = engine.evaluate(
        make_request(
            tool_name="filesystem",
            action="read",
            parameters={"path": "private/secret.txt"},
        )
    )

    assert result.allowed is False


def test_path_traversal_is_denied(
    engine: PolicyEngine,
) -> None:
    result = engine.evaluate(
        make_request(
            tool_name="filesystem",
            action="read",
            parameters={"path": "documents/../../outside.txt"},
        )
    )

    assert result.allowed is False
    assert "traversal" in result.reason.lower()


def test_absolute_path_outside_workspace_is_denied(
    engine: PolicyEngine,
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside.txt"

    result = engine.evaluate(
        make_request(
            tool_name="filesystem",
            action="read",
            parameters={"path": str(outside)},
        )
    )

    assert result.allowed is False
    assert "workspace" in result.reason.lower()


def test_protected_path_is_denied(
    engine: PolicyEngine,
    workspace: Path,
) -> None:
    result = engine.evaluate(
        make_request(
            tool_name="filesystem",
            action="read",
            parameters={"path": str(workspace / "private" / "secret.txt")},
        )
    )

    assert result.allowed is False
    assert "protected" in result.reason.lower()


def test_symlink_escape_is_denied(
    engine: PolicyEngine,
    workspace: Path,
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()

    link = workspace / "documents" / "external"
    link.symlink_to(outside, target_is_directory=True)

    result = engine.evaluate(
        make_request(
            tool_name="filesystem",
            action="read",
            parameters={"path": "documents/external/secret.txt"},
        )
    )

    assert result.allowed is False
    assert "workspace" in result.reason.lower()


def test_missing_filesystem_path_is_denied(
    engine: PolicyEngine,
) -> None:
    result = engine.evaluate(
        make_request(
            tool_name="filesystem",
            action="read",
            parameters={},
        )
    )

    assert result.allowed is False


def test_empty_filesystem_path_is_denied(
    engine: PolicyEngine,
) -> None:
    result = engine.evaluate(
        make_request(
            tool_name="filesystem",
            action="read",
            parameters={"path": "   "},
        )
    )

    assert result.allowed is False


def test_filesystem_access_without_path_permissions_is_denied(
    workspace: Path,
) -> None:
    no_path_permissions = AgentPermissions(
        agent_id="agent-001",
        tool_permissions={
            "filesystem": frozenset({"read"}),
        },
    )

    engine = PolicyEngine(
        policies={"agent-001": no_path_permissions},
        workspace_root=workspace,
    )

    result = engine.evaluate(
        make_request(
            tool_name="filesystem",
            action="read",
            parameters={"path": "documents/report.txt"},
        )
    )

    assert result.allowed is False
    assert "no filesystem path permissions" in result.reason.lower()


def test_policy_mapping_must_match_agent_identity(
    workspace: Path,
    permissions: AgentPermissions,
) -> None:
    with pytest.raises(ValueError, match="must match"):
        PolicyEngine(
            policies={"different-agent": permissions},
            workspace_root=workspace,
        )


def test_workspace_must_exist(
    tmp_path: Path,
    permissions: AgentPermissions,
) -> None:
    with pytest.raises(ValueError, match="existing directory"):
        PolicyEngine(
            policies={"agent-001": permissions},
            workspace_root=tmp_path / "missing",
        )


def test_mutating_original_permissions_cannot_escalate_access(
    workspace: Path,
    permissions: AgentPermissions,
) -> None:
    """Original permission mutations must not change engine authorization."""

    engine = PolicyEngine(
        policies={"agent-001": permissions},
        workspace_root=workspace,
    )

    # Attempt to grant a new action after engine initialization.
    permissions.tool_permissions["calculator"] = frozenset(
        {"add", "subtract", "delete"}
    )

    result = engine.evaluate(
        make_request(
            tool_name="calculator",
            action="delete",
        )
    )

    assert result.allowed is False
    assert "not authorized" in result.reason.lower()


def test_mutating_original_policy_mapping_cannot_change_engine(
    workspace: Path,
    permissions: AgentPermissions,
) -> None:
    """Changing the original policy mapping must not affect the engine."""

    original_policies = {
        "agent-001": permissions,
    }

    engine = PolicyEngine(
        policies=original_policies,
        workspace_root=workspace,
    )

    # Remove the original agent and attempt to replace its policy.
    original_policies.clear()

    original_policies["agent-001"] = AgentPermissions(
        agent_id="agent-001",
        tool_permissions={
            "calculator": frozenset({"delete"}),
        },
    )

    result = engine.evaluate(
        make_request(
            tool_name="calculator",
            action="add",
        )
    )

    assert result.allowed is True
