"""Correlate independent security findings into behavioral risk signals."""

from __future__ import annotations

from collections.abc import Iterable

from toolfence.core.enums import Severity, SignalSource
from toolfence.core.models import RiskSignal


class ThreatCorrelator:
    """Identify elevated risk from combinations of independent detectors.

    Correlation adds behavioral signals without changing or replacing the
    original detector findings. It does not calculate the final risk score
    or make an ALLOW, REVIEW, or BLOCK decision.

    Only distinct primary detector sources participate in correlation.
    Existing behavioral signals are intentionally ignored to prevent
    recursive or self-reinforcing correlation.
    """

    RULES = (
        (
            frozenset(
                {
                    SignalSource.PROMPT_INJECTION,
                    SignalSource.THREAT_DETECTOR,
                }
            ),
            Severity.CRITICAL,
            100,
            (
                "Prompt-manipulation and dangerous-command indicators "
                "were detected in the same request."
            ),
        ),
        (
            frozenset(
                {
                    SignalSource.SECRET_DETECTOR,
                    SignalSource.THREAT_DETECTOR,
                }
            ),
            Severity.CRITICAL,
            95,
            (
                "Potential credential-exposure and dangerous-command "
                "indicators were detected in the same request."
            ),
        ),
        (
            frozenset(
                {
                    SignalSource.PROMPT_INJECTION,
                    SignalSource.SECRET_DETECTOR,
                }
            ),
            Severity.HIGH,
            90,
            (
                "Prompt-manipulation and potential credential-exposure "
                "indicators were detected in the same request."
            ),
        ),
    )

    def correlate(
        self,
        signals: Iterable[RiskSignal],
    ) -> tuple[RiskSignal, ...]:
        """Return behavioral signals for recognized source combinations.

        The input iterable is consumed once. Duplicate findings from the
        same source do not increase the number of correlations.
        """

        observed_sources = {
            signal.source
            for signal in signals
            if signal.source
            in {
                SignalSource.THREAT_DETECTOR,
                SignalSource.PROMPT_INJECTION,
                SignalSource.SECRET_DETECTOR,
            }
        }

        correlated_signals: list[RiskSignal] = []

        for required_sources, severity, score, description in self.RULES:
            if required_sources.issubset(observed_sources):
                correlated_signals.append(
                    RiskSignal(
                        source=SignalSource.BEHAVIORAL,
                        severity=severity,
                        score=score,
                        description=description,
                    )
                )

        return tuple(correlated_signals)
