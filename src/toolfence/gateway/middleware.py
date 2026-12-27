"""Security middleware for the ToolFence gateway."""

from __future__ import annotations

import json

from starlette.types import ASGIApp, Message, Receive, Scope, Send


class RequestSizeLimitMiddleware:
    """Enforce a maximum HTTP request body size.

    Both Content-Length and the actual request body are checked.

    The request body is buffered before being passed to the downstream
    application. This ensures that oversized streamed requests cannot
    partially reach the application.
    """

    def __init__(
        self,
        app: ASGIApp,
        max_request_size_bytes: int,
    ) -> None:
        if max_request_size_bytes <= 0:
            raise ValueError("Request size limit must be positive.")

        self.app = app
        self.max_request_size_bytes = max_request_size_bytes

    async def __call__(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
    ) -> None:
        """Validate request size before forwarding it to the application."""

        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        content_lengths = [
            value
            for name, value in scope.get("headers", [])
            if name.lower() == b"content-length"
        ]

        if content_lengths:
            if len(content_lengths) != 1:
                await self._reject(
                    send,
                    status_code=400,
                    detail="Invalid Content-Length header.",
                )
                return

            raw_content_length = content_lengths[0]

            if not raw_content_length or not raw_content_length.isdigit():
                await self._reject(
                    send,
                    status_code=400,
                    detail="Invalid Content-Length header.",
                )
                return

            # Compare decimal strings without converting attacker-controlled
            # input to an integer. This avoids Python's integer-string limit.
            normalized_length = raw_content_length.lstrip(b"0") or b"0"
            maximum_length = str(self.max_request_size_bytes).encode("ascii")

            if len(normalized_length) > len(maximum_length) or (
                len(normalized_length) == len(maximum_length)
                and normalized_length > maximum_length
            ):
                await self._reject(
                    send,
                    status_code=413,
                    detail="Request body exceeds the configured size limit.",
                )
                return

        body_buffer = bytearray()
        total_size = 0

        while True:
            message = await receive()

            if message["type"] == "http.disconnect":
                # The client disconnected before the request was complete.
                return

            if message["type"] != "http.request":
                continue

            chunk = message.get("body", b"")
            total_size += len(chunk)

            if total_size > self.max_request_size_bytes:
                await self._reject(
                    send,
                    status_code=413,
                    detail="Request body exceeds the configured size limit.",
                )
                return

            body_buffer.extend(chunk)

            if not message.get("more_body", False):
                break

        body = bytes(body_buffer)
        body_sent = False

        async def replay_receive() -> Message:
            """Replay the validated body, then preserve the original channel."""

            nonlocal body_sent

            if not body_sent:
                body_sent = True

                return {
                    "type": "http.request",
                    "body": body,
                    "more_body": False,
                }

            return await receive()

        await self.app(scope, replay_receive, send)

    @staticmethod
    async def _reject(
        send: Send,
        status_code: int,
        detail: str,
    ) -> None:
        """Send a small JSON error response."""

        body = json.dumps(
            {"detail": detail},
            separators=(",", ":"),
        ).encode("utf-8")

        await send(
            {
                "type": "http.response.start",
                "status": status_code,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )

        await send(
            {
                "type": "http.response.body",
                "body": body,
            }
        )
