"""Command-line entry point for the ToolFence gateway."""

from __future__ import annotations

import os
from typing import TypedDict

import uvicorn

from toolfence.core.exceptions import ConfigurationError
from toolfence.gateway.configuration import create_app_from_env


class ServerSettings(TypedDict):
    """Validated settings passed to Uvicorn."""

    host: str
    port: int
    limit_concurrency: int
    timeout_keep_alive: int
    timeout_graceful_shutdown: int
    backlog: int


def _get_bounded_int(
    name: str,
    default: int,
    *,
    minimum: int,
    maximum: int,
) -> int:
    """Read an integer environment variable and enforce safe bounds."""

    raw_value = os.getenv(name)

    if raw_value is None:
        return default

    try:
        value = int(raw_value)
    except ValueError as exc:
        raise ConfigurationError(f"{name} must be an integer.") from exc

    if not minimum <= value <= maximum:
        raise ConfigurationError(f"{name} must be between {minimum} and {maximum}.")

    return value


def _load_server_settings() -> ServerSettings:
    """Validate host, port, and bounded Uvicorn resource settings."""

    host = os.getenv("TOOLFENCE_HOST", "127.0.0.1").strip()

    if not host or any(
        ord(character) < 32 or ord(character) == 127 for character in host
    ):
        raise ConfigurationError("TOOLFENCE_HOST is invalid.")

    port = _get_bounded_int(
        "TOOLFENCE_PORT",
        8000,
        minimum=1,
        maximum=65535,
    )

    limit_concurrency = _get_bounded_int(
        "TOOLFENCE_LIMIT_CONCURRENCY",
        100,
        minimum=1,
        maximum=10_000,
    )

    timeout_keep_alive = _get_bounded_int(
        "TOOLFENCE_TIMEOUT_KEEP_ALIVE",
        5,
        minimum=1,
        maximum=300,
    )

    timeout_graceful_shutdown = _get_bounded_int(
        "TOOLFENCE_TIMEOUT_GRACEFUL_SHUTDOWN",
        15,
        minimum=1,
        maximum=300,
    )

    backlog = _get_bounded_int(
        "TOOLFENCE_BACKLOG",
        128,
        minimum=1,
        maximum=65_535,
    )

    return {
        "host": host,
        "port": port,
        "limit_concurrency": limit_concurrency,
        "timeout_keep_alive": timeout_keep_alive,
        "timeout_graceful_shutdown": timeout_graceful_shutdown,
        "backlog": backlog,
    }


def main() -> None:
    """Validate configuration and start the ToolFence HTTP gateway."""

    server_settings = _load_server_settings()
    app = create_app_from_env()

    uvicorn.run(
        app,
        **server_settings,
        log_level="debug" if app.debug else "info",
        access_log=True,
        server_header=False,
    )


if __name__ == "__main__":
    main()
