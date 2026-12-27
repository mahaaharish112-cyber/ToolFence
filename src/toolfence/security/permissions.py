"""Trusted agent permission definitions."""

from pathlib import Path

from pydantic import Field, field_validator

from toolfence.core.models import CoreModel


class AgentPermissions(CoreModel):
    """Administrator-defined permissions for a trusted AI agent."""

    agent_id: str = Field(min_length=1, max_length=128)

    tool_permissions: dict[str, frozenset[str]] = Field(default_factory=dict)

    allowed_paths: tuple[Path, ...] = ()

    @field_validator("agent_id")
    @classmethod
    def validate_agent_id(cls, value: str) -> str:
        """Reject empty or whitespace-only agent identifiers."""

        if not value.strip():
            raise ValueError("Agent ID cannot be empty or whitespace.")

        return value

    @field_validator("tool_permissions")
    @classmethod
    def validate_tool_permissions(
        cls,
        value: dict[str, frozenset[str]],
    ) -> dict[str, frozenset[str]]:
        """Validate tool names and permitted actions."""

        for tool_name, actions in value.items():
            if not tool_name.strip():
                raise ValueError("Tool names cannot be empty.")

            if not actions:
                raise ValueError(f"Tool '{tool_name}' must have at least one action.")

            for action in actions:
                if not action.strip():
                    raise ValueError(f"Tool '{tool_name}' has an empty action.")

        return value

    @field_validator("allowed_paths", mode="before")
    @classmethod
    def validate_raw_allowed_paths(
        cls,
        value: object,
    ) -> object:
        """Validate raw path inputs before Path conversion."""

        if value is None:
            return ()

        if not isinstance(value, (list, tuple)):
            raise ValueError("Allowed paths must be provided as a list or tuple.")

        for path in value:
            if isinstance(path, str):
                if not path.strip():
                    raise ValueError("Allowed paths cannot be empty.")

            elif isinstance(path, Path):
                if not str(path).strip():
                    raise ValueError("Allowed paths cannot be empty.")

            else:
                raise ValueError("Allowed paths must contain strings or Path objects.")

        return value

    @field_validator("allowed_paths")
    @classmethod
    def validate_allowed_paths(
        cls,
        value: tuple[Path, ...],
    ) -> tuple[Path, ...]:
        """Validate normalized filesystem permission entries."""

        for path in value:
            if not str(path).strip():
                raise ValueError("Allowed paths cannot be empty.")

        return value
