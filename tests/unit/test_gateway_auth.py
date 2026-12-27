import pytest

from toolfence.gateway.auth import AgentAuthenticator

VALID_API_KEY = "test-agent-api-key-012345678901234567890123456789"


def test_authenticate_valid_credentials():
    authenticator = AgentAuthenticator({VALID_API_KEY: "agent-001"})

    assert authenticator.authenticate(VALID_API_KEY) == "agent-001"


def test_authenticate_invalid_credentials():
    authenticator = AgentAuthenticator({VALID_API_KEY: "agent-001"})

    assert authenticator.authenticate("invalid-api-key") is None


@pytest.mark.parametrize(
    "api_key",
    [
        "",
        "short",
        "x" * 513,
    ],
)
def test_invalid_api_keys_are_rejected(api_key):
    with pytest.raises(ValueError):
        AgentAuthenticator({api_key: "agent-001"})


@pytest.mark.parametrize(
    "agent_id",
    [
        "",
        " agent-001",
        "agent-001 ",
        "agent-\n001",
        "agent-\t001",
        "agent-\x7f",
        "x" * 129,
    ],
)
def test_invalid_agent_ids_are_rejected(agent_id):
    with pytest.raises(ValueError):
        AgentAuthenticator({VALID_API_KEY: agent_id})


def test_empty_credentials_are_rejected():
    with pytest.raises(ValueError):
        AgentAuthenticator({})


def test_authenticator_does_not_retain_raw_api_keys():
    authenticator = AgentAuthenticator({VALID_API_KEY: "agent-001"})

    assert VALID_API_KEY not in repr(authenticator._credentials)
