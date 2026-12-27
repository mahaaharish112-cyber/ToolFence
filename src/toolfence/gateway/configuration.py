"""Secure environment-based gateway configuration and bootstrap."""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

from pydantic import ValidationError

from toolfence.core.config import AppConfig
from toolfence.core.evaluator import SecurityEvaluator
from toolfence.core.exceptions import ConfigurationError
from toolfence.gateway.app import create_app
from toolfence.security.permissions import AgentPermissions
from toolfence.security.policy_engine import PolicyEngine


@dataclass(frozen=True, slots=True)
class GatewayConfiguration:
    """Validated configuration required to start the security gateway."""

    app_config: AppConfig
    credentials: Mapping[str, str]
    policies: Mapping[str, AgentPermissions]
    workspace_root: Path
    protected_paths: tuple[Path, ...]


def _reject_duplicate_json_keys(
    pairs: list[tuple[str, Any]],
) -> dict[str, Any]:
    """Reject duplicate keys instead of silently accepting the last value."""

    result: dict[str, Any] = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON object key.")

        result[key] = value

    return result


def _parse_json_value(name: str, raw_value: str) -> object:
    """Parse JSON while rejecting duplicate keys and hiding raw values."""

    try:
        return json.loads(
            raw_value,
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise ConfigurationError(
            f"Environment variable {name} contains invalid or ambiguous JSON."
        ) from exc


def _parse_json_environment(name: str) -> object:
    """Parse a required JSON environment variable without exposing its value."""

    raw_value = os.getenv(name)

    if raw_value is None or not raw_value.strip():
        raise ConfigurationError(f"Required environment variable {name} is missing.")

    return _parse_json_value(name, raw_value)


def _is_valid_agent_id(agent_id: object) -> bool:
    """Apply the same identity constraints used by gateway authentication."""

    return (
        isinstance(agent_id, str)
        and bool(agent_id)
        and len(agent_id) <= 128
        and agent_id == agent_id.strip()
        and not any(
            ord(character) < 32 or ord(character) == 127 for character in agent_id
        )
    )


def _load_credentials() -> Mapping[str, str]:
    """Load and validate API-key-to-agent mappings."""

    raw_credentials = _parse_json_environment("TOOLFENCE_AGENT_CREDENTIALS")

    if not isinstance(raw_credentials, dict) or not raw_credentials:
        raise ConfigurationError(
            "TOOLFENCE_AGENT_CREDENTIALS must be a non-empty JSON object."
        )

    credentials: dict[str, str] = {}
    assigned_agents: set[str] = set()

    for api_key, agent_id in raw_credentials.items():
        if not isinstance(api_key, str) or not isinstance(agent_id, str):
            raise ConfigurationError(
                "Credential entries must contain string API keys and agent IDs."
            )

        if not 32 <= len(api_key) <= 512 or any(
            ord(character) < 32 or ord(character) == 127 for character in api_key
        ):
            raise ConfigurationError("An agent API key is invalid.")

        if not _is_valid_agent_id(agent_id):
            raise ConfigurationError("An agent ID in the credentials is invalid.")

        if agent_id in assigned_agents:
            raise ConfigurationError(
                "Each agent must have exactly one configured API credential."
            )

        assigned_agents.add(agent_id)
        credentials[api_key] = agent_id

    return MappingProxyType(credentials)


def _load_policies() -> Mapping[str, AgentPermissions]:
    """Load and validate administrator-defined agent policies."""

    raw_policies = _parse_json_environment("TOOLFENCE_AGENT_POLICIES")

    if not isinstance(raw_policies, dict) or not raw_policies:
        raise ConfigurationError(
            "TOOLFENCE_AGENT_POLICIES must be a non-empty JSON object."
        )

    policies: dict[str, AgentPermissions] = {}

    for agent_id, policy_data in raw_policies.items():
        if not _is_valid_agent_id(agent_id):
            raise ConfigurationError("An agent policy has an invalid agent ID.")

        if not isinstance(policy_data, dict):
            raise ConfigurationError(
                f"Policy configuration for agent '{agent_id}' must be an object."
            )

        # Agent identity is defined by the outer mapping key only.
        # Reject an inner identity field instead of allowing it to override.
        if "agent_id" in policy_data:
            raise ConfigurationError(
                f"Policy configuration for agent '{agent_id}' "
                "must not define its own agent_id."
            )

        try:
            policies[agent_id] = AgentPermissions.model_validate(
                {
                    **policy_data,
                    "agent_id": agent_id,
                }
            )
        except ValidationError as exc:
            raise ConfigurationError(
                f"Permission configuration for agent '{agent_id}' is invalid."
            ) from exc

    return MappingProxyType(policies)


def _load_workspace_root() -> Path:
    """Load and validate the required workspace directory."""

    raw_path = os.getenv("TOOLFENCE_WORKSPACE_ROOT")

    if raw_path is None or not raw_path.strip():
        raise ConfigurationError(
            "TOOLFENCE_WORKSPACE_ROOT must specify an existing directory."
        )

    try:
        workspace_root = Path(raw_path).expanduser().resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        raise ConfigurationError("The configured workspace path is invalid.") from exc

    if not workspace_root.is_dir():
        raise ConfigurationError(
            "TOOLFENCE_WORKSPACE_ROOT must specify an existing directory."
        )

    return workspace_root


def _load_protected_paths() -> tuple[Path, ...]:
    """Load optional protected filesystem paths."""

    raw_value = os.getenv("TOOLFENCE_PROTECTED_PATHS")

    if raw_value is None or not raw_value.strip():
        return ()

    paths = _parse_json_value("TOOLFENCE_PROTECTED_PATHS", raw_value)

    if not isinstance(paths, list):
        raise ConfigurationError(
            "TOOLFENCE_PROTECTED_PATHS must be a JSON list of paths."
        )

    if any(not isinstance(path, str) or not path.strip() for path in paths):
        raise ConfigurationError("Protected paths must contain non-empty strings.")

    try:
        return tuple(Path(path).expanduser().resolve() for path in paths)
    except (OSError, RuntimeError, ValueError) as exc:
        raise ConfigurationError("A protected filesystem path is invalid.") from exc


def load_gateway_configuration() -> GatewayConfiguration:
    """Load and validate all configuration required by the gateway."""

    app_config = AppConfig.from_env()
    credentials = _load_credentials()
    policies = _load_policies()
    workspace_root = _load_workspace_root()
    protected_paths = _load_protected_paths()

    credential_agents = set(credentials.values())
    policy_agents = set(policies)

    if credential_agents != policy_agents:
        raise ConfigurationError(
            "Configured agent credentials and permission policies do not match."
        )

    return GatewayConfiguration(
        app_config=app_config,
        credentials=credentials,
        policies=policies,
        workspace_root=workspace_root,
        protected_paths=protected_paths,
    )


def create_app_from_env():
    """Build a fully configured gateway from validated environment settings."""

    configuration = load_gateway_configuration()

    try:
        policy_engine = PolicyEngine(
            policies=configuration.policies,
            workspace_root=configuration.workspace_root,
            protected_paths=configuration.protected_paths,
        )

        evaluator = SecurityEvaluator(
            policy_engine=policy_engine,
            config=configuration.app_config,
        )

        return create_app(
            evaluator=evaluator,
            credentials=configuration.credentials,
            config=configuration.app_config,
        )
    except (OSError, RuntimeError, ValueError) as exc:
        raise ConfigurationError(
            "The configured security gateway could not be initialized."
        ) from exc
