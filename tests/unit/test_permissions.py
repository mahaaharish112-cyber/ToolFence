"""Tests for trusted agent permission definitions."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from toolfence.security.permissions import AgentPermissions


def test_valid_agent_permissions() -> None:
    """Accept valid agent permissions."""

    permissions = AgentPermissions(
        agent_id="agent-001",
        tool_permissions={
            "calculator": frozenset({"add", "subtract"}),
        },
        allowed_paths=(Path("documents"),),
    )

    assert permissions.agent_id == "agent-001"
    assert permissions.tool_permissions["calculator"] == {
        "add",
        "subtract",
    }
    assert permissions.allowed_paths == (Path("documents"),)


def test_empty_agent_id_is_rejected() -> None:
    with pytest.raises(ValidationError):
        AgentPermissions(agent_id="")


def test_whitespace_agent_id_is_rejected() -> None:
    with pytest.raises(ValidationError):
        AgentPermissions(agent_id="   ")


def test_empty_tool_name_is_rejected() -> None:
    with pytest.raises(ValidationError):
        AgentPermissions(
            agent_id="agent-001",
            tool_permissions={"": frozenset({"read"})},
        )


def test_empty_action_set_is_rejected() -> None:
    with pytest.raises(ValidationError):
        AgentPermissions(
            agent_id="agent-001",
            tool_permissions={"filesystem": frozenset()},
        )


def test_empty_action_is_rejected() -> None:
    with pytest.raises(ValidationError):
        AgentPermissions(
            agent_id="agent-001",
            tool_permissions={"filesystem": frozenset({""})},
        )


def test_empty_allowed_path_is_rejected() -> None:
    with pytest.raises(ValidationError):
        AgentPermissions.model_validate(
            {
                "agent_id": "agent-001",
                "allowed_paths": [""],
            }
        )


def test_whitespace_allowed_path_is_rejected() -> None:
    with pytest.raises(ValidationError):
        AgentPermissions.model_validate(
            {
                "agent_id": "agent-001",
                "allowed_paths": ["   "],
            }
        )


def test_permission_model_rejects_extra_fields() -> None:
    with pytest.raises(ValidationError):
        AgentPermissions.model_validate(
            {
                "agent_id": "agent-001",
                "unexpected_permission": True,
            }
        )


def test_permission_model_prevents_attribute_assignment() -> None:
    permissions = AgentPermissions(agent_id="agent-001")

    with pytest.raises(ValidationError):
        permissions.agent_id = "agent-002"
