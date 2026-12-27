"""Evaluation metrics for the ToolFence ML classifier."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from numbers import Integral
from typing import Protocol


class ClassifierProtocol(Protocol):
    """Interface required by the evaluation function."""

    def predict(self, texts: Iterable[str]) -> Iterable[int]:
        """Predict labels for input texts."""
        ...


@dataclass(frozen=True, slots=True)
class EvaluationResult:
    """Immutable summary of binary classification performance."""

    sample_count: int
    accuracy: float
    precision: float
    recall: float
    f1_score: float
    false_positive_rate: float
    false_negative_rate: float
    true_negatives: int
    false_positives: int
    false_negatives: int
    true_positives: int
    confusion_matrix: tuple[tuple[int, int], tuple[int, int]]


def _validate_labels(labels: Iterable[int], name: str) -> tuple[int, ...]:
    """Validate and materialize binary classification labels."""

    if isinstance(labels, (str, bytes)):
        raise TypeError(f"{name} must be an iterable of integer labels.")

    try:
        values = tuple(labels)
    except TypeError as error:
        raise TypeError(f"{name} must be iterable.") from error

    if not values:
        raise ValueError(f"{name} cannot be empty.")

    for value in values:
        if (
            isinstance(value, bool)
            or not isinstance(value, Integral)
            or int(value) not in (0, 1)
        ):
            raise ValueError(f"{name} must contain only integer labels 0 or 1.")

    return tuple(int(value) for value in values)


def evaluate_classifier(
    classifier: ClassifierProtocol,
    texts: Iterable[str],
    labels: Iterable[int],
) -> EvaluationResult:
    """Evaluate a classifier against held-out labelled test samples.

    Label 0 represents benign actions.
    Label 1 represents suspicious actions.

    Confusion matrix layout:
        [[true negatives, false positives],
         [false negatives, true positives]]
    """

    if isinstance(texts, (str, bytes)):
        raise TypeError("texts must be an iterable of strings.")

    try:
        text_samples = tuple(texts)
    except TypeError as error:
        raise TypeError("texts must be iterable.") from error

    if not text_samples:
        raise ValueError("Evaluation texts cannot be empty.")

    if not all(isinstance(text, str) and bool(text.strip()) for text in text_samples):
        raise ValueError("Every evaluation text must be a non-empty string.")

    actual = _validate_labels(labels, "labels")

    if len(text_samples) != len(actual):
        raise ValueError("texts and labels must contain the same number of samples.")

    if set(actual) != {0, 1}:
        raise ValueError("Evaluation requires both benign and suspicious test samples.")

    predictions = tuple(classifier.predict(text_samples))

    predicted = _validate_labels(predictions, "predictions")

    if len(predicted) != len(actual):
        raise ValueError("Classifier returned an unexpected number of predictions.")

    true_negatives = sum(
        actual_label == 0 and predicted_label == 0
        for actual_label, predicted_label in zip(actual, predicted, strict=True)
    )

    false_positives = sum(
        actual_label == 0 and predicted_label == 1
        for actual_label, predicted_label in zip(actual, predicted, strict=True)
    )

    false_negatives = sum(
        actual_label == 1 and predicted_label == 0
        for actual_label, predicted_label in zip(actual, predicted, strict=True)
    )

    true_positives = sum(
        actual_label == 1 and predicted_label == 1
        for actual_label, predicted_label in zip(actual, predicted, strict=True)
    )

    total = len(actual)

    accuracy = (true_positives + true_negatives) / total

    precision = (
        true_positives / (true_positives + false_positives)
        if true_positives + false_positives
        else 0.0
    )

    recall = (
        true_positives / (true_positives + false_negatives)
        if true_positives + false_negatives
        else 0.0
    )

    f1_score = (
        2 * precision * recall / (precision + recall) if precision + recall else 0.0
    )

    false_positive_rate = false_positives / (false_positives + true_negatives)

    false_negative_rate = false_negatives / (false_negatives + true_positives)

    return EvaluationResult(
        sample_count=total,
        accuracy=accuracy,
        precision=precision,
        recall=recall,
        f1_score=f1_score,
        false_positive_rate=false_positive_rate,
        false_negative_rate=false_negative_rate,
        true_negatives=true_negatives,
        false_positives=false_positives,
        false_negatives=false_negatives,
        true_positives=true_positives,
        confusion_matrix=(
            (true_negatives, false_positives),
            (false_negatives, true_positives),
        ),
    )
