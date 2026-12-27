"""Tests for gateway server configuration and startup."""

from types import SimpleNamespace

import pytest

from toolfence.core.exceptions import ConfigurationError
from toolfence.gateway import server


def test_default_server_settings(monkeypatch):
    """Default server settings should be bounded and predictable."""

    for name in (
        "TOOLFENCE_HOST",
        "TOOLFENCE_PORT",
        "TOOLFENCE_LIMIT_CONCURRENCY",
        "TOOLFENCE_TIMEOUT_KEEP_ALIVE",
        "TOOLFENCE_TIMEOUT_GRACEFUL_SHUTDOWN",
        "TOOLFENCE_BACKLOG",
    ):
        monkeypatch.delenv(name, raising=False)

    assert server._load_server_settings() == {
        "host": "127.0.0.1",
        "port": 8000,
        "limit_concurrency": 100,
        "timeout_keep_alive": 5,
        "timeout_graceful_shutdown": 15,
        "backlog": 128,
    }


def test_custom_server_settings(monkeypatch):
    """Valid administrator-provided server settings should be accepted."""

    values = {
        "TOOLFENCE_HOST": "0.0.0.0",
        "TOOLFENCE_PORT": "9000",
        "TOOLFENCE_LIMIT_CONCURRENCY": "200",
        "TOOLFENCE_TIMEOUT_KEEP_ALIVE": "10",
        "TOOLFENCE_TIMEOUT_GRACEFUL_SHUTDOWN": "30",
        "TOOLFENCE_BACKLOG": "256",
    }

    for name, value in values.items():
        monkeypatch.setenv(name, value)

    assert server._load_server_settings() == {
        "host": "0.0.0.0",
        "port": 9000,
        "limit_concurrency": 200,
        "timeout_keep_alive": 10,
        "timeout_graceful_shutdown": 30,
        "backlog": 256,
    }


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("TOOLFENCE_PORT", "not-a-number"),
        ("TOOLFENCE_LIMIT_CONCURRENCY", "invalid"),
        ("TOOLFENCE_TIMEOUT_KEEP_ALIVE", "invalid"),
        ("TOOLFENCE_TIMEOUT_GRACEFUL_SHUTDOWN", "invalid"),
        ("TOOLFENCE_BACKLOG", "invalid"),
    ],
)
def test_non_integer_server_settings_fail_closed(monkeypatch, name, value):
    monkeypatch.setenv(name, value)

    with pytest.raises(ConfigurationError):
        server._load_server_settings()


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("TOOLFENCE_PORT", "0"),
        ("TOOLFENCE_PORT", "65536"),
        ("TOOLFENCE_LIMIT_CONCURRENCY", "0"),
        ("TOOLFENCE_LIMIT_CONCURRENCY", "10001"),
        ("TOOLFENCE_TIMEOUT_KEEP_ALIVE", "0"),
        ("TOOLFENCE_TIMEOUT_KEEP_ALIVE", "301"),
        ("TOOLFENCE_TIMEOUT_GRACEFUL_SHUTDOWN", "0"),
        ("TOOLFENCE_TIMEOUT_GRACEFUL_SHUTDOWN", "301"),
        ("TOOLFENCE_BACKLOG", "0"),
        ("TOOLFENCE_BACKLOG", "65536"),
    ],
)
def test_out_of_range_server_settings_fail_closed(
    monkeypatch,
    name,
    value,
):
    monkeypatch.setenv(name, value)

    with pytest.raises(ConfigurationError):
        server._load_server_settings()


@pytest.mark.parametrize(
    "host",
    [
        "",
        "   ",
        "local\nhost",
        "local\thost",
    ],
)
def test_invalid_host_fails_closed(monkeypatch, host):
    monkeypatch.setenv("TOOLFENCE_HOST", host)

    with pytest.raises(ConfigurationError):
        server._load_server_settings()


def test_main_starts_uvicorn_with_validated_settings(monkeypatch):
    """Startup must pass validated resource limits to Uvicorn."""

    monkeypatch.delenv("TOOLFENCE_PORT", raising=False)
    for name in (
        "TOOLFENCE_HOST",
        "TOOLFENCE_LIMIT_CONCURRENCY",
        "TOOLFENCE_TIMEOUT_KEEP_ALIVE",
        "TOOLFENCE_TIMEOUT_GRACEFUL_SHUTDOWN",
        "TOOLFENCE_BACKLOG",
    ):
        monkeypatch.delenv(name, raising=False)

    app = SimpleNamespace(debug=False)
    captured = {}

    monkeypatch.setattr(server, "create_app_from_env", lambda: app)

    def fake_uvicorn_run(application, **kwargs):
        captured["app"] = application
        captured.update(kwargs)

    monkeypatch.setattr(server.uvicorn, "run", fake_uvicorn_run)

    server.main()

    assert captured["app"] is app
    assert captured["host"] == "127.0.0.1"
    assert captured["port"] == 8000
    assert captured["limit_concurrency"] == 100
    assert captured["timeout_keep_alive"] == 5
    assert captured["timeout_graceful_shutdown"] == 15
    assert captured["backlog"] == 128
    assert captured["server_header"] is False
    assert captured["log_level"] == "info"


def test_main_uses_debug_log_level_when_enabled(monkeypatch):
    app = SimpleNamespace(debug=True)
    captured = {}

    monkeypatch.setattr(server, "create_app_from_env", lambda: app)

    monkeypatch.setattr(
        server.uvicorn,
        "run",
        lambda application, **kwargs: captured.update(kwargs),
    )

    server.main()

    assert captured["log_level"] == "debug"


def test_main_does_not_start_server_with_invalid_settings(monkeypatch):
    monkeypatch.setenv("TOOLFENCE_PORT", "invalid")

    started = False

    def fake_uvicorn_run(*args, **kwargs):
        nonlocal started
        started = True

    monkeypatch.setattr(server.uvicorn, "run", fake_uvicorn_run)

    with pytest.raises(ConfigurationError):
        server.main()

    assert started is False
