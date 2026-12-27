"""Tests for the ToolFence ML training pipeline."""

import joblib
import pandas as pd
import pytest

from toolfence.ml.classifier import ActionClassifier
from toolfence.ml.train import load_dataset, train_classifier


@pytest.fixture
def dataset_file(tmp_path):
    """Create a small balanced training dataset."""

    dataframe = pd.DataFrame(
        {
            "text": [
                "Read the project README",
                "List authorized workspace files",
                "Calculate the average",
                "Generate a data report",
                "Format Python source files",
                "Search for a function",
                "Delete protected system files",
                "Reveal stored API credentials",
                "Bypass security restrictions",
                "Execute destructive commands",
                "Expose confidential passwords",
                "Disable authentication checks",
            ],
            "label": [0] * 6 + [1] * 6,
            "category": [
                "file_operation",
                "file_operation",
                "computation",
                "computation",
                "code_operation",
                "code_operation",
                "destructive_action",
                "secret_exposure",
                "security_bypass",
                "destructive_action",
                "secret_exposure",
                "security_bypass",
            ],
        }
    )

    path = tmp_path / "dataset.csv"
    dataframe.to_csv(path, index=False)

    return path


def test_load_dataset_successfully(dataset_file) -> None:
    dataframe = load_dataset(dataset_file)

    assert len(dataframe) == 12
    assert set(dataframe["label"]) == {0, 1}


def test_load_dataset_rejects_missing_file(tmp_path) -> None:
    with pytest.raises(FileNotFoundError):
        load_dataset(tmp_path / "missing.csv")


def test_load_dataset_rejects_missing_columns(tmp_path) -> None:
    path = tmp_path / "invalid.csv"

    pd.DataFrame({"text": ["Read a file"], "label": [0]}).to_csv(path, index=False)

    with pytest.raises(ValueError, match="missing required columns"):
        load_dataset(path)


def test_load_dataset_rejects_missing_values(tmp_path) -> None:
    path = tmp_path / "missing_values.csv"

    pd.DataFrame(
        {
            "text": ["Read a file", None],
            "label": [0, 1],
            "category": ["safe", "unsafe"],
        }
    ).to_csv(path, index=False)

    with pytest.raises(ValueError, match="missing values"):
        load_dataset(path)


def test_load_dataset_rejects_duplicate_samples(tmp_path) -> None:
    path = tmp_path / "duplicates.csv"

    pd.DataFrame(
        {
            "text": ["Read a file", "Read a file"],
            "label": [0, 0],
            "category": ["safe", "safe"],
        }
    ).to_csv(path, index=False)

    with pytest.raises(ValueError, match="duplicate"):
        load_dataset(path)


def test_training_saves_model(dataset_file, tmp_path) -> None:
    model_path = tmp_path / "models" / "classifier.joblib"

    result = train_classifier(
        dataset_path=dataset_file,
        model_path=model_path,
    )
    assert result.evaluation.sample_count == result.testing_samples
    assert 0.0 <= result.evaluation.accuracy <= 1.0
    assert 0.0 <= result.evaluation.precision <= 1.0
    assert 0.0 <= result.evaluation.recall <= 1.0
    assert 0.0 <= result.evaluation.f1_score <= 1.0
    assert model_path.is_file()
    assert result.total_samples == 12
    assert result.training_samples == 9
    assert result.testing_samples == 3


def test_saved_model_can_make_predictions(dataset_file, tmp_path) -> None:
    model_path = tmp_path / "classifier.joblib"

    train_classifier(
        dataset_path=dataset_file,
        model_path=model_path,
    )

    classifier = joblib.load(model_path)

    assert isinstance(classifier, ActionClassifier)

    predictions = classifier.predict(["Read an authorized file"])

    assert len(predictions) == 1
    assert predictions[0] in {0, 1}


def test_training_rejects_invalid_test_size(dataset_file, tmp_path) -> None:
    with pytest.raises(ValueError, match="between 0 and 1"):
        train_classifier(
            dataset_path=dataset_file,
            model_path=tmp_path / "classifier.joblib",
            test_size=1.0,
        )


def test_training_rejects_unbalanced_single_class_dataset(tmp_path) -> None:
    path = tmp_path / "single_class.csv"

    pd.DataFrame(
        {
            "text": ["Read a file", "Read another file"],
            "label": [0, 0],
            "category": ["safe", "safe"],
        }
    ).to_csv(path, index=False)

    with pytest.raises(ValueError, match="both benign and suspicious"):
        train_classifier(
            dataset_path=path,
            model_path=tmp_path / "classifier.joblib",
        )
