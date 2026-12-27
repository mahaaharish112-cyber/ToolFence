"""Public exceptions raised by the ToolFence Python SDK."""


class ToolFenceError(Exception):
    """Base exception for SDK failures."""


class ConfigurationError(ToolFenceError):
    """Invalid SDK configuration."""


class AuthenticationError(ToolFenceError):
    """Gateway authentication failed."""


class RequestRejectedError(ToolFenceError):
    """The gateway rejected the submitted request."""


class ServiceUnavailableError(ToolFenceError):
    """The gateway or its security evaluator is unavailable."""


class TransportError(ToolFenceError):
    """An HTTP transport or timeout failure occurred."""


class ProtocolError(ToolFenceError):
    """The gateway returned an invalid or unexpected response."""


class ClientClosedError(ToolFenceError):
    """An operation was attempted using a closed SDK client."""
