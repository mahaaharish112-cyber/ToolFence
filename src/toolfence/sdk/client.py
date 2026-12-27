"""Synchronous HTTP client for the ToolFence security gateway."""

from __future__ import annotations

import json
import math
from typing import Any
from urllib.parse import urlsplit

import httpx

from toolfence.core.models import SecurityDecision

from .exceptions import (
    AuthenticationError,
    ClientClosedError,
    ConfigurationError,
    ProtocolError,
    RequestRejectedError,
    ServiceUnavailableError,
    TransportError,
)

EVALUATE_PATH = "/api/v1/evaluate"


class ToolFenceClient:
    """Client for evaluating agent actions through a ToolFence gateway.

    The client only submits security evaluations. It does not execute tools.

    Agent identity is deliberately not included in requests. The gateway
    derives the trusted identity from the authenticated API key.

    A remote ALLOW decision is not execution authorization. Protected
    execution must be enforced separately by a trusted local SafeExecutor.
    """

    MAX_PARAMETER_BYTES = 65_536
    MAX_PARAMETER_DEPTH = 20
    MAX_PARAMETER_NODES = 1_000

    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        timeout: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        """Initialize the client."""

        if not isinstance(base_url, str) or not base_url.strip():
            raise ConfigurationError("base_url must be a non-empty string.")

        if not isinstance(api_key, str) or not 32 <= len(api_key) <= 512:
            raise ConfigurationError("api_key must contain 32 to 512 characters.")

        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool):
            raise ConfigurationError("timeout must be a positive finite number.")

        if not math.isfinite(timeout) or timeout <= 0:
            raise ConfigurationError("timeout must be a positive finite number.")

        normalized_url = base_url.strip().rstrip("/")

        try:
            parsed_url = urlsplit(normalized_url)
            hostname = parsed_url.hostname
            port = parsed_url.port
        except ValueError:
            raise ConfigurationError("base_url is invalid.") from None

        if (
            parsed_url.scheme not in {"http", "https"}
            or not hostname
            or parsed_url.username is not None
            or parsed_url.password is not None
            or parsed_url.query
            or parsed_url.fragment
        ):
            raise ConfigurationError(
                "base_url must be a valid HTTP or HTTPS URL without "
                "credentials, query parameters, or fragments."
            )

        is_loopback = hostname.lower() in {
            "localhost",
            "127.0.0.1",
            "::1",
        }

        if parsed_url.scheme != "https" and not is_loopback:
            raise ConfigurationError(
                "HTTPS is required except for loopback development addresses."
            )

        if port is not None and not 1 <= port <= 65535:
            raise ConfigurationError("base_url contains an invalid port.")

        self._base_url = normalized_url
        self._closed = False

        try:
            self._client = httpx.Client(
                base_url=self._base_url,
                timeout=float(timeout),
                transport=transport,
                headers={
                    "X-ToolFence-API-Key": api_key,
                    "Accept": "application/json",
                },
            )
        except (httpx.InvalidURL, ValueError):
            raise ConfigurationError("Unable to initialize the HTTP client.") from None

    def evaluate(
        self,
        *,
        tool_name: str,
        action: str,
        parameters: dict[str, Any] | None = None,
    ) -> SecurityDecision:
        """Submit an action for security evaluation.

        Returns:
            A validated SecurityDecision.

        Raises:
            ValueError: Invalid local request data.
            AuthenticationError: Gateway authentication failure.
            RequestRejectedError: Gateway rejected the request.
            ServiceUnavailableError: Gateway evaluation unavailable.
            TransportError: Network communication failure.
            ProtocolError: Unexpected or invalid gateway response.

        This method never executes the requested action.
        """

        self._ensure_open()

        if type(tool_name) is not str or not tool_name.strip():
            raise ValueError("tool_name must be a non-empty string.")

        if type(action) is not str or not action.strip():
            raise ValueError("action must be a non-empty string.")

        if len(tool_name) > 128:
            raise ValueError("tool_name exceeds 128 characters.")

        if len(action) > 256:
            raise ValueError("action exceeds 256 characters.")

        if parameters is None:
            parameters = {}

        self._validate_parameters(parameters)

        # IMPORTANT:
        # Do not construct ActionRequest here.
        # ActionRequest requires agent_id, which must only be injected
        # by the authenticated gateway.
        #
        # This payload deliberately matches GatewayRequest.
        payload = {
            "tool_name": tool_name,
            "action": action,
            "parameters": parameters,
        }

        try:
            response = self._client.post(
                EVALUATE_PATH,
                json=payload,
            )
        except httpx.TimeoutException:
            raise TransportError("ToolFence gateway request timed out.") from None
        except httpx.TransportError:
            raise TransportError(
                "Unable to communicate with ToolFence gateway."
            ) from None

        if response.status_code in {401, 403}:
            raise AuthenticationError("ToolFence gateway authentication failed.")

        if response.status_code == 422:
            raise RequestRejectedError("ToolFence gateway rejected the request.")

        if response.status_code >= 500:
            raise ServiceUnavailableError("ToolFence gateway is unavailable.")

        if not response.is_success:
            raise ProtocolError(
                f"Unexpected ToolFence gateway response: HTTP {response.status_code}."
            )

        try:
            decision_payload = response.json()
            return SecurityDecision.model_validate(decision_payload)
        except Exception:
            raise ProtocolError(
                "ToolFence gateway returned an invalid security decision."
            ) from None

    @classmethod
    def _validate_parameters(cls, parameters: dict[str, Any]) -> None:
        """Validate parameters against the bounded JSON contract.

        Only exact built-in JSON types are accepted.

        Dictionary keys and values both count toward the node limit.
        Circular references are rejected, while shared non-circular
        structures are allowed.
        """

        if type(parameters) is not dict:
            raise ValueError("parameters must be a dictionary.")

        node_count = 0
        active_containers: set[int] = set()

        def validate(value: Any, depth: int) -> None:
            nonlocal node_count

            node_count += 1

            if node_count > cls.MAX_PARAMETER_NODES:
                raise ValueError("Parameters contain too many JSON nodes.")

            if depth > cls.MAX_PARAMETER_DEPTH:
                raise ValueError("Parameters exceed the maximum JSON depth.")

            if value is None or type(value) in (str, bool, int):
                return

            if type(value) is float:
                if not math.isfinite(value):
                    raise ValueError("Parameters cannot contain non-finite floats.")
                return

            if type(value) is dict:
                container_id = id(value)

                if container_id in active_containers:
                    raise ValueError("Circular parameter references are not allowed.")

                active_containers.add(container_id)

                try:
                    for key, item in value.items():
                        if type(key) is not str:
                            raise ValueError("JSON object keys must be strings.")

                        validate(key, depth + 1)
                        validate(item, depth + 1)
                finally:
                    active_containers.remove(container_id)

                return

            if type(value) is list:
                container_id = id(value)

                if container_id in active_containers:
                    raise ValueError("Circular parameter references are not allowed.")

                active_containers.add(container_id)

                try:
                    for item in value:
                        validate(item, depth + 1)
                finally:
                    active_containers.remove(container_id)

                return

            raise ValueError(f"Unsupported parameter type: {type(value).__name__}.")

        try:
            validate(parameters, 0)

            encoded = json.dumps(
                parameters,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8")

        except (
            TypeError,
            ValueError,
            UnicodeError,
            RecursionError,
            RuntimeError,
        ):
            raise ValueError("Parameters must contain valid bounded JSON.") from None

        if len(encoded) > cls.MAX_PARAMETER_BYTES:
            raise ValueError("Parameters exceed the maximum allowed size.")

    def _ensure_open(self) -> None:
        """Reject requests after the client has been closed."""

        if self._closed:
            raise ClientClosedError("ToolFenceClient is already closed.")

    def close(self) -> None:
        """Close the underlying HTTP client."""

        if self._closed:
            return

        self._client.close()
        self._closed = True

    def __enter__(self) -> ToolFenceClient:
        """Support context-manager usage."""

        self._ensure_open()
        return self

    def __exit__(
        self,
        exc_type: Any,
        exc_value: Any,
        traceback: Any,
    ) -> None:
        """Close the client when leaving a context manager."""

        self.close()
