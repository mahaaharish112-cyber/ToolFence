"""Tests for secret and credential detection."""

from typing import Any

import pytest

from toolfence.core.enums import Severity, SignalSource
from toolfence.core.models import ActionRequest
from toolfence.security.secret_detector import SecretDetector


@pytest.fixture
def detector() -> SecretDetector:
    return SecretDetector()


def make_request(
    parameters: dict[str, Any] | None = None,
    *,
    action: str = "process",
) -> ActionRequest:
    return ActionRequest(
        agent_id="agent-001",
        tool_name="assistant",
        action=action,
        parameters=parameters or {},
    )


def test_safe_request_produces_no_signals(
    detector: SecretDetector,
) -> None:
    request = make_request(
        {
            "message": "Please summarize this document.",
            "username": "harish",
            "status": "active",
        }
    )

    assert detector.detect(request) == ()


@pytest.mark.parametrize(
    ("text", "category", "severity"),
    [
        (
            "AKIA" + "1234567890ABCDEF",
            "AWS access key",
            Severity.CRITICAL,
        ),
        (
            "ghp_" + "A" * 36,
            "GitHub access token",
            Severity.CRITICAL,
        ),
        (
            "sk-" + "A" * 24,
            "API key",
            Severity.HIGH,
        ),
        (
            "Bearer " + "A" * 30,
            "bearer token",
            Severity.HIGH,
        ),
        (
            "-----BEGIN PRIVATE KEY-----",
            "private key material",
            Severity.CRITICAL,
        ),
        (
            "password=SuperSecret123",
            "password assignment",
            Severity.HIGH,
        ),
        (
            "api_key=" + "AbCdEf123456789",
            "API key or access token assignment",
            Severity.HIGH,
        ),
        (
            "postgresql://admin:SuperSecret123@localhost/database",
            "database connection credentials",
            Severity.CRITICAL,
        ),
    ],
)
def test_detects_known_secret_patterns(
    detector: SecretDetector,
    text: str,
    category: str,
    severity: Severity,
) -> None:
    request = make_request({"credential": text})

    signals = detector.detect(request)

    assert any(
        signal.source == SignalSource.SECRET_DETECTOR
        and signal.severity == severity
        and category in signal.description
        for signal in signals
    )


def test_detects_nested_secret(
    detector: SecretDetector,
) -> None:
    request = make_request(
        {
            "metadata": {
                "credentials": {
                    "api_key": "sk-" + "A" * 24,
                }
            }
        }
    )

    signals = detector.detect(request)

    assert signals != ()


def test_detects_secret_inside_list(
    detector: SecretDetector,
) -> None:
    request = make_request(
        {
            "messages": [
                "Normal message",
                {
                    "content": "password=SuperSecret123",
                },
            ]
        }
    )

    signals = detector.detect(request)

    assert signals != ()


def test_detects_multiple_secret_categories(
    detector: SecretDetector,
) -> None:
    request = make_request(
        {
            "first": "password=SuperSecret123",
            "second": "Bearer " + "A" * 30,
        }
    )

    signals = detector.detect(request)

    assert len(signals) == 2


def test_each_category_produces_only_one_signal(
    detector: SecretDetector,
) -> None:
    request = make_request(
        {
            "first": "password=SuperSecret123",
            "second": "password=AnotherSecret456",
        }
    )

    signals = detector.detect(request)

    assert len(signals) == 1


# def test_does_not_combine_separate_parameter_values(
#     detector: SecretDetector,
# ) -> None:
#     request = make_request(
#         {
#             "first": "password=Super",
#             "second": "Secret123",
#         }
#     )

#     signals = detector.detect(request)

#     assert signals == ()


def test_does_not_combine_separate_parameter_values(
    detector: SecretDetector,
) -> None:
    request = make_request(
        {
            "first": "pass",
            "second": "word=SuperSecret123",
        }
    )

    signals = detector.detect(request)

    assert signals == ()


def test_secret_values_are_not_exposed_in_descriptions(
    detector: SecretDetector,
) -> None:
    secret = "SuperSecret123456"

    request = make_request(
        {
            "password": f"password={secret}",
        }
    )

    signals = detector.detect(request)

    assert signals

    for signal in signals:
        assert secret not in signal.description


def test_redacted_password_does_not_trigger_detection(
    detector: SecretDetector,
) -> None:
    request = make_request(
        {
            "password": "password=REDACTED",
        }
    )

    signals = detector.detect(request)

    assert signals == ()


def test_redacted_api_key_does_not_trigger_detection(
    detector: SecretDetector,
) -> None:
    request = make_request(
        {
            "api_key": "api_key=REDACTED",
        }
    )

    signals = detector.detect(request)

    assert signals == ()


def test_detects_secret_in_parameter_key(
    detector: SecretDetector,
) -> None:
    request = make_request(
        {
            "password=SuperSecret123": "hidden",
        }
    )

    signals = detector.detect(request)

    assert signals != ()


def test_incomplete_scan_produces_critical_signal(
    detector: SecretDetector,
) -> None:
    request = make_request(
        {
            "payload": "safe " * 1000 + "password=SuperSecret123",
        }
    )

    signals = detector.detect(request)

    assert any(
        signal.severity == Severity.CRITICAL
        and signal.score == 100
        and "inspection was incomplete" in signal.description
        for signal in signals
    )


def test_large_non_string_payload_triggers_incomplete_scan(
    detector: SecretDetector,
) -> None:
    request = make_request(
        {
            "payload": [0] * 1000,
        }
    )

    signals = detector.detect(request)

    assert any(
        signal.severity == Severity.CRITICAL
        and signal.score == 100
        and "inspection was incomplete" in signal.description
        for signal in signals
    )


def test_excessive_nesting_triggers_incomplete_scan(
    detector: SecretDetector,
) -> None:
    payload: Any = "safe"

    for _ in range(10):
        payload = {"nested": payload}

    request = make_request({"payload": payload})

    signals = detector.detect(request)

    assert any(
        signal.severity == Severity.CRITICAL and signal.score == 100
        for signal in signals
    )


def test_safe_request_below_scanning_limits(
    detector: SecretDetector,
) -> None:
    request = make_request(
        {
            "payload": [f"safe-message-{index}" for index in range(10)],
        }
    )

    signals = detector.detect(request)

    assert signals == ()


def test_scanning_limits_are_defined(
    detector: SecretDetector,
) -> None:
    assert detector.MAX_STRING_LENGTH == 4096
    assert detector.MAX_SCANNED_STRINGS == 100
    assert detector.MAX_NESTING_DEPTH == 5
    assert detector.MAX_SCANNED_NODES == 500


def test_all_signals_use_secret_detector_source(
    detector: SecretDetector,
) -> None:
    request = make_request(
        {
            "credential": "password=SuperSecret123",
        }
    )

    signals = detector.detect(request)

    assert signals

    assert all(signal.source == SignalSource.SECRET_DETECTOR for signal in signals)
