"""Supplementary ML-based suspicious action detection."""

from __future__ import annotations

import math
from pathlib import Path

import joblib

from toolfence.core.enums import Severity, SignalSource
from toolfence.core.models import ActionRequest, RiskSignal
from toolfence.ml.classifier import ActionClassifier
from toolfence.ml.preprocessing import request_to_text

DEFAULT_SUSPICIOUS_THRESHOLD = 0.90


def load_trusted_classifier(model_path: Path) -> ActionClassifier:
    """Load a classifier from a trusted local Joblib artifact.

    WARNING:
        Joblib deserialization can execute arbitrary Python code.
        Only load artifacts created by a trusted ToolFence training process.
    """

    path = Path(model_path)

    if not path.is_file():
        raise FileNotFoundError(f"Model artifact not found: {path}")

    classifier = joblib.load(path)

    if not isinstance(classifier, ActionClassifier):
        raise TypeError("Model artifact does not contain an ActionClassifier.")

    return classifier


class MLRiskDetector:
    """Generate supplementary ML risk signals.

    ML predictions do not authorize or block actions independently.
    The SecurityEvaluator may escalate an otherwise safe decision to REVIEW.
    """

    def __init__(
        self,
        classifier: ActionClassifier,
        suspicious_threshold: float = DEFAULT_SUSPICIOUS_THRESHOLD,
    ) -> None:
        if not isinstance(classifier, ActionClassifier):
            raise TypeError("classifier must be an ActionClassifier.")

        if isinstance(suspicious_threshold, bool) or not isinstance(
            suspicious_threshold, (int, float)
        ):
            raise TypeError("suspicious_threshold must be a number.")

        if not math.isfinite(suspicious_threshold) or not (
            0.5 <= suspicious_threshold <= 1.0
        ):
            raise ValueError("suspicious_threshold must be between 0.5 and 1.0.")

        self.classifier = classifier
        self.suspicious_threshold = float(suspicious_threshold)

    def detect(self, request: ActionRequest) -> tuple[RiskSignal, ...]:
        """Inspect an action and return an ML signal when suspicion is high."""

        text = request_to_text(request)

        probabilities = self.classifier.predict_suspicious_probability((text,))

        if len(probabilities) != 1:
            raise ValueError("ML classifier returned an invalid result count.")

        probability = probabilities[0]

        if not math.isfinite(probability) or not 0.0 <= probability <= 1.0:
            raise ValueError("ML classifier returned an invalid probability.")

        if probability < self.suspicious_threshold:
            return ()

        return (
            RiskSignal(
                source=SignalSource.MACHINE_LEARNING,
                severity=Severity.HIGH,
                score=round(probability * 100),
                description=(
                    "Experimental ML classifier flagged this action "
                    f"as suspicious (model probability: {probability:.2f})."
                ),
            ),
        )
