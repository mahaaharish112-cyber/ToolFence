"""Tests for independent threat-signal correlation."""

from collections.abc import Iterable

import pytest

from toolfence.core.enums import Severity, SignalSource
from toolfence.core.models import RiskSignal
from toolfence.security.threat_correlator import ThreatCorrelator


def make_signal(source: SignalSource) -> RiskSignal:
    """Create a valid test signal for the supplied source."""

    return RiskSignal(
        source=source,
        severity=Severity.HIGH,
        score=80,
        description="Test security indicator.",
    )


@pytest.fixture
def correlator() -> ThreatCorrelator:
    return ThreatCorrelator()


def test_prompt_injection_and_dangerous_command_correlate(
    correlator: ThreatCorrelator,
) -> None:
    signals = (
        make_signal(SignalSource.PROMPT_INJECTION),
        make_signal(SignalSource.THREAT_DETECTOR),
    )

    result = correlator.correlate(signals)

    assert len(result) == 1
    assert result[0].source == SignalSource.BEHAVIORAL
    assert result[0].severity == Severity.CRITICAL
    assert result[0].score == 100


def test_secret_exposure_and_dangerous_command_correlate(
    correlator: ThreatCorrelator,
) -> None:
    signals = (
        make_signal(SignalSource.SECRET_DETECTOR),
        make_signal(SignalSource.THREAT_DETECTOR),
    )

    result = correlator.correlate(signals)

    assert len(result) == 1
    assert result[0].source == SignalSource.BEHAVIORAL
    assert result[0].severity == Severity.CRITICAL
    assert result[0].score == 95


def test_prompt_injection_and_secret_exposure_correlate(
    correlator: ThreatCorrelator,
) -> None:
    signals = (
        make_signal(SignalSource.PROMPT_INJECTION),
        make_signal(SignalSource.SECRET_DETECTOR),
    )

    result = correlator.correlate(signals)

    assert len(result) == 1
    assert result[0].source == SignalSource.BEHAVIORAL
    assert result[0].severity == Severity.HIGH
    assert result[0].score == 90


def test_all_three_primary_sources_produce_three_correlations(
    correlator: ThreatCorrelator,
) -> None:
    signals = (
        make_signal(SignalSource.PROMPT_INJECTION),
        make_signal(SignalSource.SECRET_DETECTOR),
        make_signal(SignalSource.THREAT_DETECTOR),
    )

    result = correlator.correlate(signals)

    assert len(result) == 3
    assert all(signal.source == SignalSource.BEHAVIORAL for signal in result)


def test_duplicate_findings_from_one_source_do_not_correlate(
    correlator: ThreatCorrelator,
) -> None:
    signals = (
        make_signal(SignalSource.PROMPT_INJECTION),
        make_signal(SignalSource.PROMPT_INJECTION),
        make_signal(SignalSource.PROMPT_INJECTION),
    )

    assert correlator.correlate(signals) == ()


@pytest.mark.parametrize(
    "signals",
    [
        (),
        (make_signal(SignalSource.POLICY),),
        (make_signal(SignalSource.MACHINE_LEARNING),),
        (
            make_signal(SignalSource.PROMPT_INJECTION),
            make_signal(SignalSource.POLICY),
        ),
    ],
)
def test_unrelated_signals_do_not_correlate(
    correlator: ThreatCorrelator,
    signals: tuple[RiskSignal, ...],
) -> None:
    assert correlator.correlate(signals) == ()


def test_existing_behavioral_signal_does_not_trigger_correlation(
    correlator: ThreatCorrelator,
) -> None:
    signals = (
        make_signal(SignalSource.BEHAVIORAL),
        make_signal(SignalSource.PROMPT_INJECTION),
    )

    assert correlator.correlate(signals) == ()


def test_correlator_accepts_one_pass_iterable(
    correlator: ThreatCorrelator,
) -> None:
    signals: Iterable[RiskSignal] = (
        signal
        for signal in (
            make_signal(SignalSource.PROMPT_INJECTION),
            make_signal(SignalSource.THREAT_DETECTOR),
        )
    )

    result = correlator.correlate(signals)

    assert len(result) == 1
    assert result[0].score == 100


def test_correlation_is_independent_of_input_order(
    correlator: ThreatCorrelator,
) -> None:
    first = (
        make_signal(SignalSource.PROMPT_INJECTION),
        make_signal(SignalSource.THREAT_DETECTOR),
    )
    second = tuple(reversed(first))

    assert correlator.correlate(first) == correlator.correlate(second)


# def test_descriptions_do_not_expose_request_contents(
#     correlator: ThreatCorrelator,
# ) -> None:
#     signals = (
#         make_signal(SignalSource.SECRET_DETECTOR),
#         make_signal(SignalSource.THREAT_DETECTOR),
#     )

#     result = correlator.correlate(signals)

#     assert len(result) == 1
#     assert "Test security indicator" not in result[0].description
#     assert "secret" not in result[0].description.lower() or (
#         "credential-exposure" in result[0].description
#     )


# def test_correlator_does_not_modify_input_signals(
#     correlator: ThreatCorrelator,
# ) -> None:
#     signals = (
#         make_signal(SignalSource.PROMPT_INJECTION),
#         make_signal(SignalSource.THREAT_DETECTOR),
#     )

#     original = signals

#     correlator.correlate(signals)

#     assert signals == original


def test_descriptions_do_not_expose_detector_content(
    correlator: ThreatCorrelator,
) -> None:
    sensitive_marker = "AKIAIOSFOD" + "NN7EXAMPLE"

    signals = (
        RiskSignal(
            source=SignalSource.SECRET_DETECTOR,
            severity=Severity.CRITICAL,
            score=95,
            description=f"Detected credential: {sensitive_marker}",
        ),
        make_signal(SignalSource.THREAT_DETECTOR),
    )

    result = correlator.correlate(signals)

    assert len(result) == 1
    assert sensitive_marker not in result[0].description


def test_correlator_does_not_modify_input_signals(
    correlator: ThreatCorrelator,
) -> None:
    signals = (
        make_signal(SignalSource.PROMPT_INJECTION),
        make_signal(SignalSource.THREAT_DETECTOR),
    )

    original = signals

    correlator.correlate(signals)

    assert signals == original
