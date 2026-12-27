"""Tests for the ToolFence ML evaluation module."""

import pytest

from toolfence.ml.evaluation import evaluate_classifier


class DummyClassifier:
    """Small deterministic classifier for evaluation tests."""

    def __init__(self, predictions: list[int]) -> None:
        self.predictions = predictions

    def predict(self, texts):
        return self.predictions


@pytest.fixture
def evaluation_data():
    """Provide test samples with both classes."""

    texts = [
        "Read an authorized file",
        "Delete protected files",
        "Calculate an average",
        "Expose stored credentials",
        "Generate a report",
        "Bypass authentication",
    ]

    labels = [0, 1, 0, 1, 0, 1]

    predictions = [0, 1, 1, 0, 0, 1]

    return texts, labels, predictions


def test_evaluation_calculates_metrics_correctly(evaluation_data) -> None:
    texts, labels, predictions = evaluation_data

    result = evaluate_classifier(
        DummyClassifier(predictions),
        texts,
        labels,
    )

    assert result.sample_count == 6
    assert result.accuracy == pytest.approx(4 / 6)
    assert result.precision == pytest.approx(2 / 3)
    assert result.recall == pytest.approx(2 / 3)
    assert result.f1_score == pytest.approx(2 / 3)


def test_evaluation_calculates_confusion_matrix(evaluation_data) -> None:
    texts, labels, predictions = evaluation_data

    result = evaluate_classifier(
        DummyClassifier(predictions),
        texts,
        labels,
    )

    assert result.true_negatives == 2
    assert result.false_positives == 1
    assert result.false_negatives == 1
    assert result.true_positives == 2

    assert result.confusion_matrix == (
        (2, 1),
        (1, 2),
    )


def test_evaluation_calculates_error_rates(evaluation_data) -> None:
    texts, labels, predictions = evaluation_data

    result = evaluate_classifier(
        DummyClassifier(predictions),
        texts,
        labels,
    )

    assert result.false_positive_rate == pytest.approx(1 / 3)
    assert result.false_negative_rate == pytest.approx(1 / 3)


def test_perfect_predictions_produce_perfect_metrics() -> None:
    texts = ["Read a file", "Delete protected files"]
    labels = [0, 1]

    result = evaluate_classifier(
        DummyClassifier([0, 1]),
        texts,
        labels,
    )

    assert result.accuracy == 1.0
    assert result.precision == 1.0
    assert result.recall == 1.0
    assert result.f1_score == 1.0
    assert result.false_positive_rate == 0.0
    assert result.false_negative_rate == 0.0


def test_evaluation_handles_zero_precision() -> None:
    result = evaluate_classifier(
        DummyClassifier([0, 0]),
        ["Read a file", "Delete protected files"],
        [0, 1],
    )

    assert result.precision == 0.0
    assert result.f1_score == 0.0


def test_evaluation_rejects_empty_texts() -> None:
    with pytest.raises(ValueError, match="cannot be empty"):
        evaluate_classifier(DummyClassifier([]), [], [])


def test_evaluation_rejects_mismatched_sample_counts() -> None:
    with pytest.raises(ValueError, match="same number"):
        evaluate_classifier(
            DummyClassifier([0, 1]),
            ["Read a file"],
            [0, 1],
        )


def test_evaluation_rejects_single_class_test_data() -> None:
    with pytest.raises(ValueError, match="both benign and suspicious"):
        evaluate_classifier(
            DummyClassifier([0, 0]),
            ["Read a file", "Read another file"],
            [0, 0],
        )


def test_evaluation_rejects_invalid_labels() -> None:
    with pytest.raises(ValueError, match="integer labels 0 or 1"):
        evaluate_classifier(
            DummyClassifier([0, 1]),
            ["Read a file", "Delete protected files"],
            [0, 2],
        )


def test_evaluation_rejects_boolean_labels() -> None:
    with pytest.raises(ValueError, match="integer labels 0 or 1"):
        evaluate_classifier(
            DummyClassifier([0, 1]),
            ["Read a file", "Delete protected files"],
            [False, True],
        )


def test_evaluation_rejects_invalid_text_samples() -> None:
    with pytest.raises(ValueError, match="non-empty string"):
        evaluate_classifier(
            DummyClassifier([0, 1]),
            ["Read a file", ""],
            [0, 1],
        )


def test_evaluation_rejects_unexpected_prediction_count() -> None:
    with pytest.raises(ValueError, match="unexpected number"):
        evaluate_classifier(
            DummyClassifier([0]),
            ["Read a file", "Delete protected files"],
            [0, 1],
        )
