import pytest

from toolfence.core.config import AppConfig
from toolfence.core.enums import Environment
from toolfence.core.exceptions import ConfigurationError


def test_default_configuration():
    config = AppConfig()

    assert config.app_name == "ToolFence"
    assert config.environment == Environment.DEVELOPMENT
    assert config.risk_review_threshold == 40
    assert config.risk_block_threshold == 80


def test_custom_configuration():
    config = AppConfig(
        environment=Environment.TESTING,
        risk_review_threshold=30,
        risk_block_threshold=70,
    )

    assert config.environment == Environment.TESTING
    assert config.risk_review_threshold == 30
    assert config.risk_block_threshold == 70


def test_review_threshold_must_be_lower_than_block():
    with pytest.raises(ConfigurationError):
        AppConfig(
            risk_review_threshold=80,
            risk_block_threshold=40,
        )


def test_threshold_cannot_exceed_100():
    with pytest.raises(ConfigurationError):
        AppConfig(
            risk_review_threshold=101,
        )


def test_max_request_size_must_be_positive():
    with pytest.raises(ConfigurationError):
        AppConfig(
            max_request_size_bytes=0,
        )


def test_environment_loading(monkeypatch):
    monkeypatch.setenv("TOOLFENCE_ENV", "testing")
    monkeypatch.setenv("TOOLFENCE_DEBUG", "true")

    config = AppConfig.from_env()

    assert config.environment == Environment.TESTING
    assert config.debug is True


def test_invalid_environment_variable():
    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setenv("TOOLFENCE_ENV", "invalid")

        with pytest.raises(ConfigurationError):
            AppConfig.from_env()


def test_invalid_boolean_variable():
    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setenv("TOOLFENCE_DEBUG", "maybe")

        with pytest.raises(ConfigurationError):
            AppConfig.from_env()


def test_production_environment_rejects_debug_mode():
    """Production configuration must never allow debug mode."""

    with pytest.raises(
        ConfigurationError,
        match="Debug mode must be disabled in production",
    ):
        AppConfig(
            environment=Environment.PRODUCTION,
            debug=True,
        )
