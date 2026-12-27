from toolfence.core.enums import (
    Decision,
    Environment,
    Severity,
)


def test_decision_values():
    assert Decision.ALLOW == "ALLOW"
    assert Decision.REVIEW == "REVIEW"
    assert Decision.BLOCK == "BLOCK"


def test_severity_values():
    assert Severity.INFO == "INFO"
    assert Severity.LOW == "LOW"
    assert Severity.MEDIUM == "MEDIUM"
    assert Severity.HIGH == "HIGH"
    assert Severity.CRITICAL == "CRITICAL"


def test_environment_values():
    assert Environment.DEVELOPMENT == "development"
    assert Environment.TESTING == "testing"
    assert Environment.PRODUCTION == "production"
