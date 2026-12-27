"""Coordinate ToolFence security checks and produce final decisions."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Protocol

from toolfence.core.config import AppConfig, settings
from toolfence.core.enums import Decision, Severity, SignalSource
from toolfence.core.models import ActionRequest, RiskSignal, SecurityDecision
from toolfence.core.risk_aggregator import RiskAggregator
from toolfence.security.prompt_injection import PromptInjectionDetector
from toolfence.security.secret_detector import SecretDetector
from toolfence.security.threat_correlator import ThreatCorrelator
from toolfence.security.threat_detector import ThreatDetector


class PolicyResultProtocol(Protocol):
    """Read-only interface for a policy evaluation result."""

    @property
    def allowed(self) -> bool:
        """Whether the requested action is authorized."""
        ...

    @property
    def reason(self) -> str:
        """Explanation of the policy result."""
        ...


class PolicyEngineProtocol(Protocol):
    """Interface required from a policy engine."""

    def evaluate(self, request: ActionRequest) -> PolicyResultProtocol:
        """Evaluate whether the requested action is authorized."""
        ...


class DetectorProtocol(Protocol):
    """Interface shared by security detectors."""

    def detect(self, request: ActionRequest) -> tuple[RiskSignal, ...]:
        """Inspect a request and return detected risk signals."""
        ...


class ThreatCorrelatorProtocol(Protocol):
    """Interface for correlating independent security findings."""

    def correlate(
        self,
        signals: Iterable[RiskSignal],
    ) -> tuple[RiskSignal, ...]:
        """Return additional behavioral risk signals."""
        ...


class RiskAggregatorProtocol(Protocol):
    """Interface for deterministic risk aggregation."""

    def aggregate(self, signals: Iterable[RiskSignal]) -> int:
        """Calculate the aggregate risk score."""
        ...


class SecurityEvaluator:
    """Evaluate requests using deterministic and optional ML components.

    Policy violations and critical deterministic findings always BLOCK.

    ML cannot lower deterministic risk or independently BLOCK a request.
    A suspicious ML signal may escalate an otherwise ALLOW decision to REVIEW.

    Failures in configured security components produce fail-closed BLOCK
    decisions.
    """

    def __init__(
        self,
        policy_engine: PolicyEngineProtocol,
        config: AppConfig | None = None,
        threat_detector: DetectorProtocol | None = None,
        prompt_injection_detector: DetectorProtocol | None = None,
        secret_detector: DetectorProtocol | None = None,
        threat_correlator: ThreatCorrelatorProtocol | None = None,
        risk_aggregator: RiskAggregatorProtocol | None = None,
        ml_detector: DetectorProtocol | None = None,
    ) -> None:
        self.policy_engine = policy_engine
        self.config = config if config is not None else settings

        self.threat_detector = (
            threat_detector if threat_detector is not None else ThreatDetector()
        )
        self.prompt_injection_detector = (
            prompt_injection_detector
            if prompt_injection_detector is not None
            else PromptInjectionDetector()
        )
        self.secret_detector = (
            secret_detector if secret_detector is not None else SecretDetector()
        )
        self.threat_correlator = (
            threat_correlator if threat_correlator is not None else ThreatCorrelator()
        )
        self.risk_aggregator = (
            risk_aggregator if risk_aggregator is not None else RiskAggregator()
        )

        # ML remains disabled unless explicitly configured.
        self.ml_detector = ml_detector

    def evaluate(self, request: ActionRequest) -> SecurityDecision:
        """Evaluate an agent request and return its security decision."""

        # Stage 1: deterministic authorization.
        try:
            policy_result = self.policy_engine.evaluate(request)

            if not isinstance(policy_result.allowed, bool) or not isinstance(
                policy_result.reason, str
            ):
                raise ValueError("Invalid policy evaluation result.")

        except Exception:
            return self._fail_closed(
                request,
                SignalSource.POLICY,
                "Policy evaluation failed. The request was blocked.",
            )

        if not policy_result.allowed:
            policy_signal = RiskSignal(
                source=SignalSource.POLICY,
                severity=Severity.CRITICAL,
                score=100,
                description="The requested action violates an authorization policy.",
            )

            return self._build_decision(
                request=request,
                decision=Decision.BLOCK,
                risk_score=100,
                signals=(policy_signal,),
                reasons=(
                    policy_result.reason,
                    "Unauthorized actions cannot be approved through risk scoring.",
                ),
            )

        # Stage 2: independent deterministic detectors.
        detectors = (
            (self.threat_detector, SignalSource.THREAT_DETECTOR),
            (self.prompt_injection_detector, SignalSource.PROMPT_INJECTION),
            (self.secret_detector, SignalSource.SECRET_DETECTOR),
        )

        signals: list[RiskSignal] = []

        for detector, source in detectors:
            try:
                detected = detector.detect(request)

                if not isinstance(detected, tuple) or not all(
                    isinstance(signal, RiskSignal) for signal in detected
                ):
                    raise ValueError("Invalid detector result.")

                signals.extend(detected)

            except Exception:
                return self._fail_closed(
                    request,
                    source,
                    "A security detector failed. The request was blocked.",
                )

        # Stage 3: correlate independent threat findings.
        try:
            correlated_result = self.threat_correlator.correlate(tuple(signals))
            correlated_signals = tuple(correlated_result)

            if not all(isinstance(signal, RiskSignal) for signal in correlated_signals):
                raise ValueError("Invalid correlation result.")

            all_signals = tuple(signals) + correlated_signals

        except Exception:
            return self._fail_closed(
                request,
                SignalSource.BEHAVIORAL,
                "Threat correlation failed. The request was blocked.",
            )

        # Stage 4: calculate deterministic risk.
        try:
            risk_score = self.risk_aggregator.aggregate(all_signals)

            if (
                isinstance(risk_score, bool)
                or not isinstance(risk_score, int)
                or not 0 <= risk_score <= 100
            ):
                raise ValueError("Invalid aggregated risk score.")

        except Exception:
            return self._fail_closed(
                request,
                SignalSource.BEHAVIORAL,
                "Risk aggregation failed. The request was blocked.",
            )

        # Stage 5: determine the decision from deterministic findings.
        critical_threat = any(
            signal.severity == Severity.CRITICAL
            and signal.source != SignalSource.MACHINE_LEARNING
            for signal in all_signals
        )

        if critical_threat:
            decision = Decision.BLOCK
        elif risk_score >= self.config.risk_block_threshold:
            decision = Decision.BLOCK
        elif risk_score >= self.config.risk_review_threshold:
            decision = Decision.REVIEW
        else:
            decision = Decision.ALLOW

        # Stage 6: optional supplementary ML assessment.
        if self.ml_detector is not None:
            try:
                ml_signals = self.ml_detector.detect(request)

                if not isinstance(ml_signals, tuple) or not all(
                    isinstance(signal, RiskSignal)
                    and signal.source == SignalSource.MACHINE_LEARNING
                    for signal in ml_signals
                ):
                    raise ValueError("Invalid ML detector result.")

                all_signals = all_signals + ml_signals

            except Exception:
                return self._fail_closed(
                    request,
                    SignalSource.MACHINE_LEARNING,
                    "ML assessment failed. The request was blocked.",
                )

            # ML may escalate ALLOW to REVIEW, but never BLOCK.
            if decision == Decision.ALLOW and ml_signals:
                decision = Decision.REVIEW

        reasons = tuple(dict.fromkeys(signal.description for signal in all_signals))

        if not reasons:
            reasons = ("No recognized security threats were detected.",)

        return self._build_decision(
            request=request,
            decision=decision,
            risk_score=risk_score,
            signals=all_signals,
            reasons=reasons,
        )

    def _fail_closed(
        self,
        request: ActionRequest,
        source: SignalSource,
        reason: str,
    ) -> SecurityDecision:
        """Return a safe BLOCK decision after a component failure."""

        failure_signal = RiskSignal(
            source=source,
            severity=Severity.CRITICAL,
            score=100,
            description=reason,
        )

        return self._build_decision(
            request=request,
            decision=Decision.BLOCK,
            risk_score=100,
            signals=(failure_signal,),
            reasons=(reason,),
        )

    def _build_decision(
        self,
        request: ActionRequest,
        decision: Decision,
        risk_score: int,
        signals: tuple[RiskSignal, ...],
        reasons: tuple[str, ...],
    ) -> SecurityDecision:
        """Construct a validated security decision."""

        return SecurityDecision(
            request_id=request.request_id,
            decision=decision,
            risk_score=risk_score,
            requires_approval=decision == Decision.REVIEW,
            reasons=reasons,
            signals=signals,
            policy_version=self.config.policy_version,
        )
