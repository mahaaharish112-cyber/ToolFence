import pytest

from toolfence.core.enums import Severity, SignalSource
from toolfence.core.models import RiskSignal
from toolfence.core.risk_aggregator import RiskAggregator


@pytest.fixture
def aggregator():
    return RiskAggregator()


def make_signal(
    source: SignalSource,
    score: int,
    severity: Severity = Severity.MEDIUM,
) -> RiskSignal:
    return RiskSignal(
        source=source,
        severity=severity,
        score=score,
        description="Test security signal.",
    )


def test_empty_signals_produce_zero(aggregator):
    assert aggregator.aggregate(()) == 0


def test_single_signal_preserves_its_score(aggregator):
    signals = (make_signal(SignalSource.THREAT_DETECTOR, 65),)

    assert aggregator.aggregate(signals) == 65


def test_highest_signal_establishes_base_score(aggregator):
    signals = (
        make_signal(SignalSource.THREAT_DETECTOR, 30),
        make_signal(SignalSource.SECRET_DETECTOR, 75),
    )

    assert aggregator.aggregate(signals) == 80


def test_independent_sources_add_diversity_bonus(aggregator):
    signals = (
        make_signal(SignalSource.THREAT_DETECTOR, 50),
        make_signal(SignalSource.SECRET_DETECTOR, 40),
        make_signal(SignalSource.PROMPT_INJECTION, 30),
    )

    assert aggregator.aggregate(signals) == 60


def test_duplicate_source_does_not_add_diversity_bonus(aggregator):
    signals = (
        make_signal(SignalSource.THREAT_DETECTOR, 50),
        make_signal(SignalSource.THREAT_DETECTOR, 40),
        make_signal(SignalSource.THREAT_DETECTOR, 30),
    )

    assert aggregator.aggregate(signals) == 50


def test_diversity_bonus_is_capped(aggregator):
    signals = tuple(
        make_signal(source, 40)
        for source in SignalSource
        if source != SignalSource.MACHINE_LEARNING
    )

    assert aggregator.aggregate(signals) == 55


def test_score_never_exceeds_100(aggregator):
    signals = (
        make_signal(SignalSource.THREAT_DETECTOR, 100),
        make_signal(SignalSource.SECRET_DETECTOR, 100),
        make_signal(SignalSource.PROMPT_INJECTION, 100),
    )

    assert aggregator.aggregate(signals) == 100


def test_machine_learning_signal_is_excluded(aggregator):
    signals = (
        make_signal(
            SignalSource.MACHINE_LEARNING,
            100,
            Severity.CRITICAL,
        ),
    )

    assert aggregator.aggregate(signals) == 0


def test_machine_learning_does_not_increase_deterministic_score(
    aggregator,
):
    signals_without_ml = (make_signal(SignalSource.THREAT_DETECTOR, 50),)

    signals_with_ml = (
        make_signal(SignalSource.THREAT_DETECTOR, 50),
        make_signal(
            SignalSource.MACHINE_LEARNING,
            100,
            Severity.CRITICAL,
        ),
    )

    assert aggregator.aggregate(signals_without_ml) == aggregator.aggregate(
        signals_with_ml
    )


def test_input_signals_are_not_modified(aggregator):
    signals = (
        make_signal(SignalSource.THREAT_DETECTOR, 60),
        make_signal(SignalSource.SECRET_DETECTOR, 70),
    )

    original = signals

    aggregator.aggregate(signals)

    assert signals == original


def test_generator_input_is_supported(aggregator):
    signals = (
        make_signal(source, score)
        for source, score in (
            (SignalSource.THREAT_DETECTOR, 40),
            (SignalSource.SECRET_DETECTOR, 50),
        )
    )

    assert aggregator.aggregate(signals) == 55
