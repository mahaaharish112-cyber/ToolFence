"""Tests for secure gateway configuration and application bootstrap."""

import json
from typing import cast

import pytest
from fastapi.testclient import TestClient

from toolfence.core.exceptions import ConfigurationError
from toolfence.gateway.configuration import (
    create_app_from_env,
    load_gateway_configuration,
)


@pytest.fixture
def gateway_environment(monkeypatch, tmp_path):
    """Provide a valid isolated gateway configuration."""

    workspace = tmp_path / "workspace"
    workspace.mkdir()

    protected = workspace / "secrets"
    protected.mkdir()

    credentials = {"test-agent-api-key-012345678901234567890123456789": "agent-001"}

    policies = {
        "agent-001": {
            "tool_permissions": {
                "calculator": ["add", "subtract"],
                "filesystem": ["read"],
            },
            "allowed_paths": ["documents"],
        }
    }

    monkeypatch.setenv(
        "TOOLFENCE_AGENT_CREDENTIALS",
        json.dumps(credentials),
    )
    monkeypatch.setenv(
        "TOOLFENCE_AGENT_POLICIES",
        json.dumps(policies),
    )
    monkeypatch.setenv(
        "TOOLFENCE_WORKSPACE_ROOT",
        str(workspace),
    )
    monkeypatch.setenv(
        "TOOLFENCE_PROTECTED_PATHS",
        json.dumps([str(protected)]),
    )

    return {
        "workspace": workspace,
        "protected": protected,
        "credentials": credentials,
        "policies": policies,
    }


def test_load_valid_gateway_configuration(gateway_environment):
    config = load_gateway_configuration()

    assert config.workspace_root == gateway_environment["workspace"]
    assert config.credentials == gateway_environment["credentials"]
    assert set(config.policies) == {"agent-001"}
    assert config.protected_paths == (gateway_environment["protected"],)


def test_credentials_are_immutable(gateway_environment):
    config = load_gateway_configuration()

    with pytest.raises(TypeError):
        cast(
            dict[str, str],
            config.credentials,
        )["another-key"] = "another-agent"


def test_policies_are_immutable(gateway_environment):
    config = load_gateway_configuration()

    with pytest.raises(TypeError):
        cast(
            dict,
            config.policies,
        )["another-agent"] = config.policies["agent-001"]


def test_missing_credentials_fails_closed(
    gateway_environment,
    monkeypatch,
):
    monkeypatch.delenv("TOOLFENCE_AGENT_CREDENTIALS")

    with pytest.raises(ConfigurationError):
        load_gateway_configuration()


def test_invalid_credentials_json_fails_closed(
    gateway_environment,
    monkeypatch,
):
    monkeypatch.setenv("TOOLFENCE_AGENT_CREDENTIALS", "{invalid-json")

    with pytest.raises(ConfigurationError):
        load_gateway_configuration()


@pytest.mark.parametrize(
    "credentials",
    [
        [],
        {},
        {"short": "agent-001"},
        {"x" * 33: ""},
        {"x" * 33: "a" * 129},
    ],
)
def test_invalid_credential_values_fail_closed(
    gateway_environment,
    monkeypatch,
    credentials,
):
    monkeypatch.setenv(
        "TOOLFENCE_AGENT_CREDENTIALS",
        json.dumps(credentials),
    )

    with pytest.raises(ConfigurationError):
        load_gateway_configuration()


def test_duplicate_agent_credentials_fail_closed(
    gateway_environment,
    monkeypatch,
):
    credentials = {
        "x" * 40: "agent-001",
        "y" * 40: "agent-001",
    }

    monkeypatch.setenv(
        "TOOLFENCE_AGENT_CREDENTIALS",
        json.dumps(credentials),
    )

    with pytest.raises(ConfigurationError):
        load_gateway_configuration()


def test_missing_agent_policy_fails_closed(
    gateway_environment,
    monkeypatch,
):
    monkeypatch.setenv(
        "TOOLFENCE_AGENT_POLICIES",
        json.dumps({}),
    )

    with pytest.raises(ConfigurationError):
        load_gateway_configuration()


def test_invalid_policy_json_fails_closed(
    gateway_environment,
    monkeypatch,
):
    monkeypatch.setenv("TOOLFENCE_AGENT_POLICIES", "{invalid-json")

    with pytest.raises(ConfigurationError):
        load_gateway_configuration()


def test_invalid_agent_policy_fails_closed(
    gateway_environment,
    monkeypatch,
):
    policies = {
        "agent-001": {
            "tool_permissions": {
                "calculator": [],
            }
        }
    }

    monkeypatch.setenv(
        "TOOLFENCE_AGENT_POLICIES",
        json.dumps(policies),
    )

    with pytest.raises(ConfigurationError):
        load_gateway_configuration()


def test_credential_without_policy_fails_closed(
    gateway_environment,
    monkeypatch,
):
    policies = {
        "another-agent": {
            "tool_permissions": {
                "calculator": ["add"],
            }
        }
    }

    monkeypatch.setenv(
        "TOOLFENCE_AGENT_POLICIES",
        json.dumps(policies),
    )

    with pytest.raises(ConfigurationError):
        load_gateway_configuration()


def test_policy_without_credential_fails_closed(
    gateway_environment,
    monkeypatch,
):
    credentials = {
        "test-agent-api-key-012345678901234567890123456789": "agent-001",
        "another-agent-api-key-012345678901234567890123456789": "agent-002",
    }

    monkeypatch.setenv(
        "TOOLFENCE_AGENT_CREDENTIALS",
        json.dumps(credentials),
    )

    with pytest.raises(ConfigurationError):
        load_gateway_configuration()


def test_missing_workspace_fails_closed(
    gateway_environment,
    monkeypatch,
):
    monkeypatch.setenv(
        "TOOLFENCE_WORKSPACE_ROOT",
        str(gateway_environment["workspace"] / "missing"),
    )

    with pytest.raises(ConfigurationError):
        load_gateway_configuration()


def test_missing_workspace_environment_fails_closed(
    gateway_environment,
    monkeypatch,
):
    monkeypatch.delenv("TOOLFENCE_WORKSPACE_ROOT")

    with pytest.raises(ConfigurationError):
        load_gateway_configuration()


def test_invalid_protected_paths_fail_closed(
    gateway_environment,
    monkeypatch,
):
    monkeypatch.setenv("TOOLFENCE_PROTECTED_PATHS", '{"not":"a list"}')

    with pytest.raises(ConfigurationError):
        load_gateway_configuration()


def test_gateway_application_bootstrap(gateway_environment):
    app = create_app_from_env()

    with TestClient(app) as client:
        health_response = client.get("/health")
        info_response = client.get("/api/v1/info")

        assert health_response.status_code == 200
        assert health_response.json()["status"] == "healthy"

        assert info_response.status_code == 200
        assert info_response.json()["name"] == "ToolFence"

        evaluation_response = client.post(
            "/api/v1/evaluate",
            headers={
                "X-ToolFence-API-Key": (
                    "test-agent-api-key-012345678901234567890123456789"
                )
            },
            json={
                "tool_name": "calculator",
                "action": "add",
                "parameters": {
                    "a": 10,
                    "b": 20,
                },
            },
        )

        assert evaluation_response.status_code == 200
        assert evaluation_response.json()["decision"] == "ALLOW"


def test_duplicate_credential_json_keys_fail_closed(
    gateway_environment,
    monkeypatch,
):
    monkeypatch.setenv(
        "TOOLFENCE_AGENT_CREDENTIALS",
        '{"' + "x" * 40 + '":"agent-001","' + "x" * 40 + '":"agent-002"}',
    )

    with pytest.raises(ConfigurationError):
        load_gateway_configuration()


def test_duplicate_nested_policy_json_keys_fail_closed(
    gateway_environment,
    monkeypatch,
):
    monkeypatch.setenv(
        "TOOLFENCE_AGENT_POLICIES",
        (
            '{"agent-001":{"tool_permissions":{"calculator":["add"],'
            '"calculator":["subtract"]}}}'
        ),
    )

    with pytest.raises(ConfigurationError):
        load_gateway_configuration()


def test_policy_cannot_override_agent_identity(
    gateway_environment,
    monkeypatch,
):
    policies = {
        "agent-001": {
            "agent_id": "another-agent",
            "tool_permissions": {
                "calculator": ["add"],
            },
        }
    }

    monkeypatch.setenv("TOOLFENCE_AGENT_POLICIES", json.dumps(policies))

    with pytest.raises(ConfigurationError):
        load_gateway_configuration()


@pytest.mark.parametrize(
    "agent_id",
    [
        " agent-001",
        "agent-001 ",
        "agent-\n001",
        "agent-\t001",
        "agent-" + "x" * 128,
    ],
)
def test_invalid_agent_identity_fails_closed(
    gateway_environment,
    monkeypatch,
    agent_id,
):
    credentials = {
        "test-agent-api-key-012345678901234567890123456789": agent_id,
    }

    monkeypatch.setenv(
        "TOOLFENCE_AGENT_CREDENTIALS",
        json.dumps(credentials),
    )

    with pytest.raises(ConfigurationError):
        load_gateway_configuration()


def test_duplicate_protected_path_json_keys_fail_closed(
    gateway_environment,
    monkeypatch,
):
    monkeypatch.setenv(
        "TOOLFENCE_PROTECTED_PATHS",
        '{"path":"one","path":"two"}',
    )

    with pytest.raises(ConfigurationError):
        load_gateway_configuration()


def test_production_debug_mode_fails_closed(
    gateway_environment,
    monkeypatch,
):
    from toolfence.core.config import AppConfig

    monkeypatch.setenv("TOOLFENCE_ENV", "production")
    monkeypatch.setenv("TOOLFENCE_DEBUG", "true")

    with pytest.raises(ConfigurationError):
        AppConfig.from_env()


def test_production_debug_mode_defaults_to_disabled(
    gateway_environment,
    monkeypatch,
):
    from toolfence.core.config import AppConfig

    monkeypatch.setenv("TOOLFENCE_ENV", "production")
    monkeypatch.delenv("TOOLFENCE_DEBUG", raising=False)

    config = AppConfig.from_env()

    assert config.debug is False


def test_bootstrap_normalizes_authenticator_initialization_error(
    gateway_environment,
    monkeypatch,
):
    from toolfence.gateway import configuration

    def fail_create_app(**kwargs):
        raise ValueError("Internal authentication initialization failure.")

    monkeypatch.setattr(configuration, "create_app", fail_create_app)

    with pytest.raises(
        ConfigurationError,
        match="security gateway could not be initialized",
    ):
        create_app_from_env()
