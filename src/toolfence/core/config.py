"""Centralized ToolFence application configuration."""

import os
from dataclasses import dataclass

from toolfence.core.enums import Environment
from toolfence.core.exceptions import ConfigurationError


def _get_bool(name: str, default: bool) -> bool:
    """Read and validate a boolean environment variable."""

    value = os.getenv(name)

    if value is None:
        return default

    normalized = value.strip().lower()

    if normalized in {"true", "1", "yes", "on"}:
        return True

    if normalized in {"false", "0", "no", "off"}:
        return False

    raise ConfigurationError(f"Invalid boolean value for {name}.")


def _get_int(name: str, default: int) -> int:
    """Read and validate an integer environment variable."""

    value = os.getenv(name)

    if value is None:
        return default

    try:
        return int(value)
    except ValueError as exc:
        raise ConfigurationError(f"Invalid integer value for {name}.") from exc


@dataclass(frozen=True, slots=True)
class AppConfig:
    """Application-wide configuration."""

    app_name: str = "ToolFence"
    environment: Environment = Environment.DEVELOPMENT
    debug: bool = False
    database_url: str = "sqlite:///./toolfence.db"
    policy_version: str = "1.0"
    max_request_size_bytes: int = 1_048_576
    risk_review_threshold: int = 40
    risk_block_threshold: int = 80

    def __post_init__(self) -> None:
        """Validate configuration values."""

        if not 0 <= self.risk_review_threshold <= 100:
            raise ConfigurationError("Review threshold must be between 0 and 100.")

        if not 0 <= self.risk_block_threshold <= 100:
            raise ConfigurationError("Block threshold must be between 0 and 100.")

        if self.risk_review_threshold >= self.risk_block_threshold:
            raise ConfigurationError(
                "Review threshold must be lower than block threshold."
            )

        if self.max_request_size_bytes <= 0:
            raise ConfigurationError("Maximum request size must be positive.")

        if not self.app_name.strip():
            raise ConfigurationError("Application name cannot be empty.")

        if not self.database_url.strip():
            raise ConfigurationError("Database URL cannot be empty.")

        if self.environment is Environment.PRODUCTION and self.debug:
            raise ConfigurationError("Debug mode must be disabled in production.")

    @classmethod
    def from_env(cls) -> "AppConfig":
        """Create application configuration from environment variables."""

        try:
            environment = Environment(
                os.getenv("TOOLFENCE_ENV", "development").strip().lower()
            )
        except ValueError as exc:
            raise ConfigurationError("Invalid TOOLFENCE_ENV value.") from exc

        return cls(
            app_name=os.getenv("TOOLFENCE_APP_NAME", "ToolFence"),
            environment=environment,
            debug=_get_bool("TOOLFENCE_DEBUG", False),
            database_url=os.getenv(
                "TOOLFENCE_DATABASE_URL",
                "sqlite:///./toolfence.db",
            ),
            policy_version=os.getenv("TOOLFENCE_POLICY_VERSION", "1.0"),
            max_request_size_bytes=_get_int(
                "TOOLFENCE_MAX_REQUEST_SIZE",
                1_048_576,
            ),
            risk_review_threshold=_get_int("TOOLFENCE_REVIEW_THRESHOLD", 40),
            risk_block_threshold=_get_int("TOOLFENCE_BLOCK_THRESHOLD", 80),
        )


settings = AppConfig.from_env()
