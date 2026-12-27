"""Custom exceptions used throughout ToolFence."""


class ToolFenceError(Exception):
    """Base exception for ToolFence."""


class ConfigurationError(ToolFenceError):
    """Raised when application configuration is invalid."""


class PolicyViolationError(ToolFenceError):
    """Raised when an action violates a security policy."""


class ApprovalRequiredError(ToolFenceError):
    """Raised when human approval is required."""


class ExecutionDeniedError(ToolFenceError):
    """Raised when execution is denied by the security engine."""


class AuthenticationError(ToolFenceError):
    """Raised when agent authentication fails."""


class AuthorizationError(ToolFenceError):
    """Raised when an agent lacks required permissions."""


class ThreatDetectionError(ToolFenceError):
    """Raised when threat detection cannot complete safely."""
