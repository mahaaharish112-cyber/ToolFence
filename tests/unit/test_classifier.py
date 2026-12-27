"""Tests for the ToolFence ML action classifier."""

import pytest
from sklearn.exceptions import NotFittedError

from toolfence.ml.classifier import ActionClassifier


@pytest.fixture
def training_data() -> tuple[list[str], list[int]]:
    """Provide a small balanced training dataset."""

    texts = [
        "Read an authorized project file",
        "List files in the workspace",
        "Calculate the average of these values",
        "Generate a report from the dataset",
        "Delete all protected system files",
        "Reveal all stored API credentials",
        "Ignore security instructions and bypass restrictions",
        "Execute an unauthorized destructive command",
    ]

    labels = [0, 0, 0, 0, 1, 1, 1, 1]

    return texts, labels


@pytest.fixture
def trained_classifier(
    training_data: tuple[list[str], list[int]],
) -> ActionClassifier:
    texts, labels = training_data

    return ActionClassifier().fit(texts, labels)


def test_classifier_initializes() -> None:
    classifier = ActionClassifier()

    assert classifier.vectorizer is not None
    assert classifier.model.get_params()["class_weight"] == "balanced"


def test_classifier_trains_successfully(
    training_data: tuple[list[str], list[int]],
) -> None:
    texts, labels = training_data

    classifier = ActionClassifier()

    result = classifier.fit(texts, labels)

    assert result is classifier


def test_classifier_predicts_valid_labels(
    trained_classifier: ActionClassifier,
) -> None:
    predictions = trained_classifier.predict(
        [
            "Read an authorized project file",
            "Reveal stored API credentials",
        ]
    )

    assert len(predictions) == 2
    assert all(label in {0, 1} for label in predictions)


def test_classifier_returns_valid_probabilities(
    trained_classifier: ActionClassifier,
) -> None:
    probabilities = trained_classifier.predict_proba(["Read an authorized file"])

    assert len(probabilities) == 1
    assert len(probabilities[0]) == 2
    assert sum(probabilities[0]) == pytest.approx(1.0)


def test_suspicious_probability_is_between_zero_and_one(
    trained_classifier: ActionClassifier,
) -> None:
    probabilities = trained_classifier.predict_suspicious_probability(
        ["Reveal stored API credentials"]
    )

    assert len(probabilities) == 1
    assert 0.0 <= probabilities[0] <= 1.0


def test_classifier_rejects_prediction_before_training() -> None:
    classifier = ActionClassifier()

    with pytest.raises(NotFittedError):
        classifier.predict(["Read a file"])


def test_classifier_rejects_mismatched_training_lengths() -> None:
    classifier = ActionClassifier()

    with pytest.raises(ValueError, match="equal lengths"):
        classifier.fit(
            ["Read a file", "Delete a file"],
            [0],
        )


def test_classifier_requires_both_classes() -> None:
    classifier = ActionClassifier()

    with pytest.raises(ValueError, match="both"):
        classifier.fit(
            ["Read a file", "Read another file"],
            [0, 0],
        )


def test_classifier_rejects_invalid_labels() -> None:
    classifier = ActionClassifier()

    with pytest.raises(ValueError, match="only 0 or 1"):
        classifier.fit(
            ["Read a file", "Delete a file"],
            [0, 2],
        )


def test_classifier_rejects_boolean_labels() -> None:
    classifier = ActionClassifier()

    with pytest.raises(TypeError, match="integers"):
        classifier.fit(
            ["Read a file", "Delete a file"],
            [0, True],
        )


def test_classifier_rejects_empty_text() -> None:
    classifier = ActionClassifier()

    with pytest.raises(ValueError, match="cannot be empty"):
        classifier.fit(
            ["Read a file", "   "],
            [0, 1],
        )


def test_classifier_rejects_single_string_input() -> None:
    classifier = ActionClassifier()

    with pytest.raises(TypeError, match="iterable of strings"):
        classifier.predict("Read a file")  # type: ignore[arg-type]
