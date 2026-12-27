"""Tests for ToolFence request-size middleware."""

from __future__ import annotations

import asyncio
from collections.abc import Iterable

import pytest
from starlette.types import Message, Receive, Scope, Send

from toolfence.gateway.middleware import RequestSizeLimitMiddleware


async def unused_app(
    scope: Scope,
    receive: Receive,
    send: Send,
) -> None:
    return None


def run_asgi(
    middleware: RequestSizeLimitMiddleware,
    messages: Iterable[Message],
    *,
    app_scope_type: str = "http",
    headers: list[tuple[bytes, bytes]] | None = None,
) -> tuple[list[Message], list[Message], bool]:
    """Run middleware with controlled ASGI messages."""

    incoming = iter(messages)
    sent: list[Message] = []
    downstream_received: list[Message] = []
    app_called = False

    async def receive() -> Message:
        try:
            return next(incoming)
        except StopIteration:
            return {"type": "http.disconnect"}

    async def send(message: Message) -> None:
        sent.append(message)

    async def app(
        scope: Scope,
        app_receive: Receive,
        app_send: Send,
    ) -> None:
        nonlocal app_called
        app_called = True

        # Read the replayed body.
        first_message = await app_receive()
        downstream_received.append(first_message)

        # Read the next event to verify original receive semantics.
        second_message = await app_receive()
        downstream_received.append(second_message)

    scope: Scope = {
        "type": app_scope_type,
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/test",
        "raw_path": b"/test",
        "query_string": b"",
        "headers": headers or [],
        "server": ("127.0.0.1", 8000),
        "client": ("127.0.0.1", 12345),
    }

    async def execute() -> None:
        await middleware(scope, receive, send)

    asyncio.run(execute())

    return sent, downstream_received, app_called


def test_accepts_request_within_size_limit() -> None:
    """A request within the configured limit reaches the application."""

    app_called = False
    received: list[Message] = []

    async def app(
        scope: Scope,
        receive: Receive,
        send: Send,
    ) -> None:
        nonlocal app_called
        app_called = True

        received.append(await receive())

    messages = [
        {
            "type": "http.request",
            "body": b"12345",
            "more_body": False,
        },
        {"type": "http.disconnect"},
    ]

    incoming = iter(messages)
    sent: list[Message] = []

    async def receive() -> Message:
        return next(incoming)

    async def send(message: Message) -> None:
        sent.append(message)

    scope: Scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/test",
        "raw_path": b"/test",
        "query_string": b"",
        "headers": [],
        "server": ("127.0.0.1", 8000),
        "client": ("127.0.0.1", 12345),
    }

    middleware = RequestSizeLimitMiddleware(
        app=app,
        max_request_size_bytes=10,
    )

    async def execute() -> None:
        await middleware(scope, receive, send)

    asyncio.run(execute())

    assert app_called is True
    assert sent == []

    assert received == [
        {
            "type": "http.request",
            "body": b"12345",
            "more_body": False,
        }
    ]


def test_replays_request_body_and_preserves_disconnect() -> None:
    """The body is replayed once and later receives preserve disconnect."""

    received: list[Message] = []
    sent: list[Message] = []

    async def app(
        scope: Scope,
        receive: Receive,
        send: Send,
    ) -> None:
        received.append(await receive())
        received.append(await receive())

    incoming = iter(
        [
            {
                "type": "http.request",
                "body": b"hello ",
                "more_body": True,
            },
            {
                "type": "http.request",
                "body": b"world",
                "more_body": False,
            },
            {"type": "http.disconnect"},
        ]
    )

    async def receive() -> Message:
        return next(incoming)

    async def send(message: Message) -> None:
        sent.append(message)

    scope: Scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/test",
        "raw_path": b"/test",
        "query_string": b"",
        "headers": [],
        "server": ("127.0.0.1", 8000),
        "client": ("127.0.0.1", 12345),
    }

    middleware = RequestSizeLimitMiddleware(
        app=app,
        max_request_size_bytes=20,
    )

    async def execute() -> None:
        await middleware(scope, receive, send)

    asyncio.run(execute())

    assert received[0] == {
        "type": "http.request",
        "body": b"hello world",
        "more_body": False,
    }
    assert received[1] == {"type": "http.disconnect"}
    assert sent == []


@pytest.mark.parametrize(
    "headers",
    [
        [(b"content-length", b"11")],
        [
            (b"content-length", b"1"),
            (b"content-length", b"1"),
        ],
        [(b"content-length", b"-1")],
        [(b"content-length", b"+1")],
        [(b"content-length", b"1.5")],
        [(b"content-length", b"abc")],
        [(b"content-length", b"")],
        [(b"content-length", b"1, 1")],
        [(b"content-length", b"9" * 5000)],
    ],
)
def test_rejects_invalid_or_oversized_content_length(
    headers: list[tuple[bytes, bytes]],
) -> None:
    """Invalid and oversized Content-Length values are rejected."""

    middleware = RequestSizeLimitMiddleware(
        app=unused_app,  # Replaced below.
        max_request_size_bytes=10,
    )

    sent, _, app_called = run_asgi(
        middleware,
        messages=[],
        headers=headers,
    )

    assert app_called is False
    assert sent[0]["status"] in (400, 413)


def test_rejects_oversized_streamed_body() -> None:
    """A streamed body exceeding the limit never reaches the application."""

    app_called = False
    sent: list[Message] = []

    async def app(
        scope: Scope,
        receive: Receive,
        send: Send,
    ) -> None:
        nonlocal app_called
        app_called = True

    messages = [
        {
            "type": "http.request",
            "body": b"123456",
            "more_body": True,
        },
        {
            "type": "http.request",
            "body": b"78901",
            "more_body": False,
        },
    ]

    incoming = iter(messages)

    async def receive() -> Message:
        return next(incoming)

    async def send(message: Message) -> None:
        sent.append(message)

    scope: Scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/test",
        "raw_path": b"/test",
        "query_string": b"",
        "headers": [],
        "server": ("127.0.0.1", 8000),
        "client": ("127.0.0.1", 12345),
    }

    middleware = RequestSizeLimitMiddleware(
        app=app,
        max_request_size_bytes=10,
    )

    async def execute() -> None:
        await middleware(scope, receive, send)

    asyncio.run(execute())

    assert app_called is False
    assert sent[0]["status"] == 413


def test_client_disconnect_during_body_buffering() -> None:
    """A disconnected client does not reach the downstream application."""

    app_called = False
    sent: list[Message] = []

    async def app(
        scope: Scope,
        receive: Receive,
        send: Send,
    ) -> None:
        nonlocal app_called
        app_called = True

    messages = [
        {
            "type": "http.request",
            "body": b"partial",
            "more_body": True,
        },
        {"type": "http.disconnect"},
    ]

    incoming = iter(messages)

    async def receive() -> Message:
        return next(incoming)

    async def send(message: Message) -> None:
        sent.append(message)

    scope: Scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/test",
        "raw_path": b"/test",
        "query_string": b"",
        "headers": [],
        "server": ("127.0.0.1", 8000),
        "client": ("127.0.0.1", 12345),
    }

    middleware = RequestSizeLimitMiddleware(
        app=app,
        max_request_size_bytes=20,
    )

    async def execute() -> None:
        await middleware(scope, receive, send)

    asyncio.run(execute())

    assert app_called is False
    assert sent == []


def test_non_http_scope_bypasses_http_body_validation() -> None:
    """Non-HTTP ASGI scopes are delegated directly."""

    app_called = False

    async def app(
        scope: Scope,
        receive: Receive,
        send: Send,
    ) -> None:
        nonlocal app_called
        app_called = True

    middleware = RequestSizeLimitMiddleware(
        app=app,
        max_request_size_bytes=10,
    )

    messages = [{"type": "http.disconnect"}]

    sent, _, _ = run_asgi(
        middleware,
        messages,
        app_scope_type="lifespan",
    )

    assert app_called is True
    assert sent == []


def test_constructor_rejects_non_positive_limit() -> None:
    """The middleware requires a positive request-size limit."""

    async def app(
        scope: Scope,
        receive: Receive,
        send: Send,
    ) -> None:
        return None

    with pytest.raises(ValueError, match="must be positive"):
        RequestSizeLimitMiddleware(app, 0)

    with pytest.raises(ValueError, match="must be positive"):
        RequestSizeLimitMiddleware(app, -1)
