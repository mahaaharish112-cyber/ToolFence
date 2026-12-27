from toolfence.core.exceptions import (
    ApprovalRequiredError,
    AuthorizationError,
    ConfigurationError,
    ExecutionDeniedError,
    PolicyViolationError,
    ThreatDetectionError,
    ToolFenceError,
)


def test_custom_exceptions_inherit_from_base():
    exceptions = [
        ConfigurationError,
        PolicyViolationError,
        ApprovalRequiredError,
        ExecutionDeniedError,
        AuthorizationError,
        ThreatDetectionError,
    ]

    for exception in exceptions:
        assert issubclass(exception, ToolFenceError)


def test_exception_can_be_raised():
    try:
        raise PolicyViolationError("Access denied.")

    except ToolFenceError as exc:
        assert str(exc) == "Access denied."
