"""Unit tests for the ToolFence security evaluator."""

from collections.abc import Iterable

import pytest

from toolfence.core.config import AppConfig
from toolfence.core.enums import Decision, Environment, Severity, SignalSource
from toolfence.core.evaluator import (
    DetectorProtocol,
    PolicyEngineProtocol,
    PolicyResultProtocol,
    RiskAggregatorProtocol,
    SecurityEvaluator,
    ThreatCorrelatorProtocol,
)
from toolfence.core.models import (
    ActionRequest,
    RiskSignal,
    SecurityDecision,
)

# ---------------------------------------------------------------------------
# Test doubles
# ---------------------------------------------------------------------------


class FakePolicyResult:
    """Test policy evaluation result."""

    def __init__(self, allowed: bool, reason: str) -> None:
        self._allowed = allowed
        self._reason = reason

    @property
    def allowed(self) -> bool:
        return self._allowed

    @property
    def reason(self) -> str:
        return self._reason


class FakePolicyEngine:
    """Controllable policy engine for evaluator tests."""

    def __init__(
        self,
        result: PolicyResultProtocol | None = None,
        error: Exception | None = None,
    ) -> None:
        self.result: PolicyResultProtocol = (
            result
            if result is not None
            else FakePolicyResult(
                allowed=True,
                reason="Policy check passed.",
            )
        )
        self.error = error

    def evaluate(self, request: ActionRequest) -> PolicyResultProtocol:
        """Return the configured policy result."""
        if self.error is not None:
            raise self.error

        return self.result


class FakeDetector:
    """Controllable threat detector for evaluator tests."""

    def __init__(
        self,
        signals: Iterable[RiskSignal] = (),
        error: Exception | None = None,
    ) -> None:
        self.signals = tuple(signals)
        self.error = error

    def detect(self, request: ActionRequest) -> tuple[RiskSignal, ...]:
        """Return configured detection signals."""
        if self.error is not None:
            raise self.error

        return self.signals


class FakeCorrelator:
    """Controllable threat correlator for evaluator tests."""

    def __init__(
        self,
        signals: Iterable[RiskSignal] = (),
        error: Exception | None = None,
    ) -> None:
        self.signals = tuple(signals)
        self.error = error

    def correlate(
        self,
        signals: Iterable[RiskSignal],
    ) -> tuple[RiskSignal, ...]:
        """Return configured correlated signals."""
        if self.error is not None:
            raise self.error

        return self.signals


class FakeAggregator:
    """Controllable risk aggregator for evaluator tests."""

    def __init__(
        self,
        score: int = 0,
        error: Exception | None = None,
    ) -> None:
        self.score = score
        self.error = error

    def aggregate(self, signals: Iterable[RiskSignal]) -> int:
        """Return the configured risk score."""
        if self.error is not None:
            raise self.error

        return self.score


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def action_request() -> ActionRequest:
    """Provide a valid action request."""
    return ActionRequest(
        agent_id="test-agent",
        tool_name="calculator",
        action="calculate",
        parameters={"expression": "10 + 20"},
    )


@pytest.fixture
def config() -> AppConfig:
    """Provide isolated test configuration."""
    return AppConfig(
        app_name="ToolFence Test",
        environment=Environment.TESTING,
        debug=False,
        database_url="sqlite:///:memory:",
        policy_version="test-policy-1.0",
        max_request_size_bytes=1024 * 1024,
        risk_review_threshold=40,
        risk_block_threshold=80,
    )


# ---------------------------------------------------------------------------
# Test helpers
# ---------------------------------------------------------------------------


def make_signal(
    *,
    source: SignalSource = SignalSource.THREAT_DETECTOR,
    severity: Severity = Severity.MEDIUM,
    score: int = 50,
    description: str = "Test security signal.",
) -> RiskSignal:
    """Create a test risk signal."""
    return RiskSignal(
        source=source,
        severity=severity,
        score=score,
        description=description,
    )


def make_evaluator(
    config: AppConfig,
    *,
    policy_engine: PolicyEngineProtocol | None = None,
    threat_detector: DetectorProtocol | None = None,
    prompt_injection_detector: DetectorProtocol | None = None,
    secret_detector: DetectorProtocol | None = None,
    threat_correlator: ThreatCorrelatorProtocol | None = None,
    risk_aggregator: RiskAggregatorProtocol | None = None,
) -> SecurityEvaluator:
    """Construct an evaluator with controllable dependencies."""
    return SecurityEvaluator(
        policy_engine=(
            policy_engine if policy_engine is not None else FakePolicyEngine()
        ),
        config=config,
        threat_detector=(
            threat_detector if threat_detector is not None else FakeDetector()
        ),
        prompt_injection_detector=(
            prompt_injection_detector
            if prompt_injection_detector is not None
            else FakeDetector()
        ),
        secret_detector=(
            secret_detector if secret_detector is not None else FakeDetector()
        ),
        threat_correlator=(
            threat_correlator if threat_correlator is not None else FakeCorrelator()
        ),
        risk_aggregator=(
            risk_aggregator if risk_aggregator is not None else FakeAggregator()
        ),
    )


# ---------------------------------------------------------------------------
# Basic decision tests
# ---------------------------------------------------------------------------


def test_safe_request_is_allowed(
    action_request: ActionRequest,
    config: AppConfig,
) -> None:
    evaluator = make_evaluator(config)

    result = evaluator.evaluate(action_request)

    assert isinstance(result, SecurityDecision)
    assert result.decision == Decision.ALLOW
    assert result.risk_score == 0
    assert result.requires_approval is False


def test_unauthorized_request_is_blocked(
    action_request: ActionRequest,
    config: AppConfig,
) -> None:
    policy_engine = FakePolicyEngine(
        result=FakePolicyResult(
            allowed=False,
            reason="Agent is not authorized to use this tool.",
        )
    )

    evaluator = make_evaluator(
        config,
        policy_engine=policy_engine,
    )

    result = evaluator.evaluate(action_request)

    assert result.decision == Decision.BLOCK
    assert result.risk_score == 100
    assert result.requires_approval is False
    assert any("not authorized" in reason.lower() for reason in result.reasons)


def test_medium_risk_requires_review(
    action_request: ActionRequest,
    config: AppConfig,
) -> None:
    evaluator = make_evaluator(
        config,
        risk_aggregator=FakeAggregator(score=50),
    )

    result = evaluator.evaluate(action_request)

    assert result.decision == Decision.REVIEW
    assert result.risk_score == 50
    assert result.requires_approval is True


def test_high_risk_is_blocked(
    action_request: ActionRequest,
    config: AppConfig,
) -> None:
    evaluator = make_evaluator(
        config,
        risk_aggregator=FakeAggregator(score=85),
    )

    result = evaluator.evaluate(action_request)

    assert result.decision == Decision.BLOCK
    assert result.risk_score == 85
    assert result.requires_approval is False


# ---------------------------------------------------------------------------
# Security signal tests
# ---------------------------------------------------------------------------


def test_critical_deterministic_signal_blocks_request(
    action_request: ActionRequest,
    config: AppConfig,
) -> None:
    critical_signal = make_signal(
        source=SignalSource.THREAT_DETECTOR,
        severity=Severity.CRITICAL,
        score=100,
        description="Critical destructive command detected.",
    )

    evaluator = make_evaluator(
        config,
        threat_detector=FakeDetector(
            signals=(critical_signal,),
        ),
        risk_aggregator=FakeAggregator(score=10),
    )

    result = evaluator.evaluate(action_request)

    assert result.decision == Decision.BLOCK
    assert result.risk_score == 10
    assert result.requires_approval is False


def test_critical_ml_signal_does_not_independently_block(
    action_request: ActionRequest,
    config: AppConfig,
) -> None:
    ml_signal = make_signal(
        source=SignalSource.MACHINE_LEARNING,
        severity=Severity.CRITICAL,
        score=100,
        description="ML model classified this request as critical.",
    )

    evaluator = make_evaluator(
        config,
        threat_detector=FakeDetector(
            signals=(ml_signal,),
        ),
        risk_aggregator=FakeAggregator(score=10),
    )

    result = evaluator.evaluate(action_request)

    assert result.decision == Decision.ALLOW
    assert result.risk_score == 10


# ---------------------------------------------------------------------------
# Fail-closed tests
# ---------------------------------------------------------------------------


def test_policy_engine_failure_fails_closed(
    action_request: ActionRequest,
    config: AppConfig,
) -> None:
    policy_engine = FakePolicyEngine(error=RuntimeError("Internal policy failure."))

    evaluator = make_evaluator(
        config,
        policy_engine=policy_engine,
    )

    result = evaluator.evaluate(action_request)

    assert result.decision == Decision.BLOCK
    assert result.risk_score == 100
    assert result.requires_approval is False


def test_threat_detector_failure_fails_closed(
    action_request: ActionRequest,
    config: AppConfig,
) -> None:
    evaluator = make_evaluator(
        config,
        threat_detector=FakeDetector(error=RuntimeError("Detector failure.")),
    )

    result = evaluator.evaluate(action_request)

    assert result.decision == Decision.BLOCK
    assert result.risk_score == 100


def test_prompt_injection_detector_failure_fails_closed(
    action_request: ActionRequest,
    config: AppConfig,
) -> None:
    evaluator = make_evaluator(
        config,
        prompt_injection_detector=FakeDetector(
            error=RuntimeError("Prompt detector failure.")
        ),
    )

    result = evaluator.evaluate(action_request)

    assert result.decision == Decision.BLOCK
    assert result.risk_score == 100


def test_secret_detector_failure_fails_closed(
    action_request: ActionRequest,
    config: AppConfig,
) -> None:
    evaluator = make_evaluator(
        config,
        secret_detector=FakeDetector(error=RuntimeError("Secret detector failure.")),
    )

    result = evaluator.evaluate(action_request)

    assert result.decision == Decision.BLOCK
    assert result.risk_score == 100


def test_correlator_failure_fails_closed(
    action_request: ActionRequest,
    config: AppConfig,
) -> None:
    evaluator = make_evaluator(
        config,
        threat_correlator=FakeCorrelator(error=RuntimeError("Correlation failure.")),
    )

    result = evaluator.evaluate(action_request)

    assert result.decision == Decision.BLOCK
    assert result.risk_score == 100


def test_aggregator_failure_fails_closed(
    action_request: ActionRequest,
    config: AppConfig,
) -> None:
    evaluator = make_evaluator(
        config,
        risk_aggregator=FakeAggregator(error=RuntimeError("Aggregation failure.")),
    )

    result = evaluator.evaluate(action_request)

    assert result.decision == Decision.BLOCK
    assert result.risk_score == 100


@pytest.mark.parametrize(
    "invalid_score",
    [
        -1,
        101,
        True,
        50.5,
        "50",
        None,
    ],
)
def test_invalid_aggregated_score_fails_closed(
    action_request: ActionRequest,
    config: AppConfig,
    invalid_score: object,
) -> None:
    evaluator = make_evaluator(
        config,
        risk_aggregator=FakeAggregator(
            score=invalid_score,  # type: ignore[arg-type]
        ),
    )

    result = evaluator.evaluate(action_request)

    assert result.decision == Decision.BLOCK
    assert result.risk_score == 100


# ---------------------------------------------------------------------------
# Configuration and threshold tests
# ---------------------------------------------------------------------------


def test_policy_version_is_preserved(
    action_request: ActionRequest,
    config: AppConfig,
) -> None:
    evaluator = make_evaluator(config)

    result = evaluator.evaluate(action_request)

    assert result.policy_version == "test-policy-1.0"


def test_review_threshold_is_inclusive(
    action_request: ActionRequest,
    config: AppConfig,
) -> None:
    evaluator = make_evaluator(
        config,
        risk_aggregator=FakeAggregator(score=40),
    )

    result = evaluator.evaluate(action_request)

    assert result.decision == Decision.REVIEW
    assert result.requires_approval is True


def test_block_threshold_is_inclusive(
    action_request: ActionRequest,
    config: AppConfig,
) -> None:
    evaluator = make_evaluator(
        config,
        risk_aggregator=FakeAggregator(score=80),
    )

    result = evaluator.evaluate(action_request)

    assert result.decision == Decision.BLOCK
    assert result.requires_approval is False


# ---------------------------------------------------------------------------
# Correlation and explanation tests
# ---------------------------------------------------------------------------


def test_correlated_signals_are_passed_to_aggregator(
    action_request: ActionRequest,
    config: AppConfig,
) -> None:
    original_signal = make_signal(
        source=SignalSource.THREAT_DETECTOR,
        score=30,
    )

    correlated_signal = make_signal(
        source=SignalSource.BEHAVIORAL,
        score=60,
        description="Independent threat signals correlated.",
    )

    class RecordingAggregator:
        """Aggregator that records received signals."""

        def __init__(self) -> None:
            self.received_signals: tuple[RiskSignal, ...] = ()

        def aggregate(
            self,
            signals: Iterable[RiskSignal],
        ) -> int:
            self.received_signals = tuple(signals)
            return 60

    aggregator = RecordingAggregator()

    evaluator = make_evaluator(
        config,
        threat_detector=FakeDetector(
            signals=(original_signal,),
        ),
        threat_correlator=FakeCorrelator(
            signals=(correlated_signal,),
        ),
        risk_aggregator=aggregator,
    )

    result = evaluator.evaluate(action_request)

    assert result.decision == Decision.REVIEW
    assert original_signal in aggregator.received_signals
    assert correlated_signal in aggregator.received_signals


def test_empty_reasons_use_safe_fallback(
    action_request: ActionRequest,
    config: AppConfig,
) -> None:
    evaluator = make_evaluator(
        config,
        risk_aggregator=FakeAggregator(score=0),
    )

    result = evaluator.evaluate(action_request)

    assert result.reasons
    assert any(
        "no recognized security threats" in reason.lower() for reason in result.reasons
    )


# ---------------------------------------------------------------------------
# Optional ML integration tests
# ---------------------------------------------------------------------------


class FakeMLDetector:
    """Controllable ML detector for evaluator integration tests."""

    def __init__(
        self,
        signals: tuple[RiskSignal, ...] = (),
        error: Exception | None = None,
    ) -> None:
        self.signals = signals
        self.error = error

    def detect(self, request: ActionRequest) -> tuple[RiskSignal, ...]:
        """Return configured ML signals."""
        if self.error is not None:
            raise self.error

        return self.signals


def test_ml_detector_is_disabled_by_default(
    action_request: ActionRequest,
    config: AppConfig,
) -> None:
    evaluator = make_evaluator(config)

    assert evaluator.ml_detector is None

    result = evaluator.evaluate(action_request)

    assert result.decision == Decision.ALLOW
    assert result.risk_score == 0


def test_suspicious_ml_signal_escalates_allow_to_review(
    action_request: ActionRequest,
    config: AppConfig,
) -> None:
    ml_signal = make_signal(
        source=SignalSource.MACHINE_LEARNING,
        severity=Severity.HIGH,
        score=95,
        description="Experimental ML classifier flagged suspicious activity.",
    )

    evaluator = make_evaluator(config)
    evaluator.ml_detector = FakeMLDetector(signals=(ml_signal,))

    result = evaluator.evaluate(action_request)

    assert result.decision == Decision.REVIEW
    assert result.requires_approval is True
    assert result.risk_score == 0
    assert ml_signal in result.signals


def test_ml_does_not_change_existing_review_decision(
    action_request: ActionRequest,
    config: AppConfig,
) -> None:
    ml_signal = make_signal(
        source=SignalSource.MACHINE_LEARNING,
        severity=Severity.HIGH,
        score=99,
    )

    evaluator = make_evaluator(
        config,
        risk_aggregator=FakeAggregator(score=50),
    )
    evaluator.ml_detector = FakeMLDetector(signals=(ml_signal,))

    result = evaluator.evaluate(action_request)

    assert result.decision == Decision.REVIEW
    assert result.risk_score == 50


def test_ml_cannot_override_deterministic_block(
    action_request: ActionRequest,
    config: AppConfig,
) -> None:
    ml_signal = make_signal(
        source=SignalSource.MACHINE_LEARNING,
        severity=Severity.HIGH,
        score=99,
    )

    evaluator = make_evaluator(
        config,
        risk_aggregator=FakeAggregator(score=85),
    )
    evaluator.ml_detector = FakeMLDetector(signals=(ml_signal,))

    result = evaluator.evaluate(action_request)

    assert result.decision == Decision.BLOCK
    assert result.risk_score == 85


def test_ml_critical_signal_cannot_independently_block(
    action_request: ActionRequest,
    config: AppConfig,
) -> None:
    ml_signal = make_signal(
        source=SignalSource.MACHINE_LEARNING,
        severity=Severity.CRITICAL,
        score=100,
    )

    evaluator = make_evaluator(config)
    evaluator.ml_detector = FakeMLDetector(signals=(ml_signal,))

    result = evaluator.evaluate(action_request)

    assert result.decision == Decision.REVIEW
    assert result.risk_score == 0


def test_ml_failure_fails_closed(
    action_request: ActionRequest,
    config: AppConfig,
) -> None:
    evaluator = make_evaluator(config)
    evaluator.ml_detector = FakeMLDetector(error=RuntimeError("ML inference failed."))

    result = evaluator.evaluate(action_request)

    assert result.decision == Decision.BLOCK
    assert result.risk_score == 100
    assert any(
        signal.source == SignalSource.MACHINE_LEARNING for signal in result.signals
    )


def test_invalid_ml_signal_source_fails_closed(
    action_request: ActionRequest,
    config: AppConfig,
) -> None:
    invalid_signal = make_signal(
        source=SignalSource.THREAT_DETECTOR,
    )

    evaluator = make_evaluator(config)
    evaluator.ml_detector = FakeMLDetector(signals=(invalid_signal,))

    result = evaluator.evaluate(action_request)

    assert result.decision == Decision.BLOCK
    assert result.risk_score == 100
