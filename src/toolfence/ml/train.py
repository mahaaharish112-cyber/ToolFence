"""Reproducible training pipeline for the ToolFence ML classifier."""

from __future__ import annotations

import argparse
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

import joblib
import pandas as pd
from sklearn.model_selection import train_test_split

from toolfence.ml.classifier import ActionClassifier
from toolfence.ml.evaluation import EvaluationResult, evaluate_classifier

REQUIRED_COLUMNS = {"text", "label", "category"}

DEFAULT_DATASET_PATH = Path("datasets/raw/agent_actions.csv")
DEFAULT_MODEL_PATH = Path("models/action_classifier.joblib")


@dataclass(frozen=True, slots=True)
class TrainingResult:
    """Summary of a completed model training run."""

    total_samples: int
    training_samples: int
    testing_samples: int
    benign_samples: int
    suspicious_samples: int
    model_path: Path
    evaluation: EvaluationResult


def load_dataset(dataset_path: Path) -> pd.DataFrame:
    """Load and validate the labelled training dataset."""

    if not dataset_path.is_file():
        raise FileNotFoundError(f"Dataset not found: {dataset_path}")

    dataframe = pd.read_csv(dataset_path)

    missing_columns = REQUIRED_COLUMNS.difference(dataframe.columns)

    if missing_columns:
        raise ValueError(
            f"Dataset is missing required columns: {sorted(missing_columns)}"
        )

    if dataframe.empty:
        raise ValueError("Training dataset cannot be empty.")

    dataframe = dataframe.loc[:, ["text", "label", "category"]].copy()

    if dataframe.isnull().any().any():
        raise ValueError("Dataset contains missing values.")

    if (
        not dataframe["text"]
        .map(lambda value: isinstance(value, str) and bool(value.strip()))
        .all()
    ):
        raise ValueError("Every text sample must be a non-empty string.")

    if (
        not dataframe["category"]
        .map(lambda value: isinstance(value, str) and bool(value.strip()))
        .all()
    ):
        raise ValueError("Every category must be a non-empty string.")

    if not dataframe["label"].isin([0, 1]).all():
        raise ValueError("Labels must contain only 0 or 1.")

    if dataframe.duplicated(subset=["text", "label"]).any():
        raise ValueError("Dataset contains duplicate text-label pairs.")

    if dataframe["label"].nunique() != 2:
        raise ValueError("Training requires both benign and suspicious classes.")

    class_counts = dataframe["label"].value_counts()

    if (class_counts < 2).any():
        raise ValueError(
            "Each class must contain at least two samples for stratified splitting."
        )

    return dataframe


def save_model(classifier: ActionClassifier, model_path: Path) -> None:
    """Persist the trained classifier using an atomic file replacement.

    Only load model files produced by a trusted training process.
    Joblib artifacts use Python serialization and must not be loaded
    from untrusted sources.
    """

    model_path.parent.mkdir(parents=True, exist_ok=True)

    temporary_path: Path | None = None

    try:
        with tempfile.NamedTemporaryFile(
            prefix=f".{model_path.stem}_",
            suffix=".tmp",
            dir=model_path.parent,
            delete=False,
        ) as temporary_file:
            temporary_path = Path(temporary_file.name)

        joblib.dump(classifier, temporary_path)
        os.replace(temporary_path, model_path)

    finally:
        if temporary_path is not None and temporary_path.exists():
            temporary_path.unlink()


def train_classifier(
    dataset_path: Path = DEFAULT_DATASET_PATH,
    model_path: Path = DEFAULT_MODEL_PATH,
    test_size: float = 0.25,
    random_state: int = 42,
) -> TrainingResult:
    """Train and persist the ToolFence action classifier."""

    if isinstance(test_size, bool) or not isinstance(test_size, (int, float)):
        raise TypeError("test_size must be a number.")

    if not 0.0 < test_size < 1.0:
        raise ValueError("test_size must be between 0 and 1.")

    if isinstance(random_state, bool) or not isinstance(random_state, int):
        raise TypeError("random_state must be an integer.")

    dataset = load_dataset(Path(dataset_path))

    texts = dataset["text"].tolist()
    labels = dataset["label"].tolist()

    training_texts, testing_texts, training_labels, testing_labels = train_test_split(
        texts,
        labels,
        test_size=test_size,
        random_state=random_state,
        stratify=labels,
    )

    classifier = ActionClassifier(random_state=random_state)

    classifier.fit(training_texts, training_labels)

    evaluation = evaluate_classifier(
        classifier=classifier,
        texts=testing_texts,
        labels=testing_labels,
    )

    destination = Path(model_path)
    save_model(classifier, destination)

    class_counts = dataset["label"].value_counts()

    return TrainingResult(
        total_samples=len(dataset),
        training_samples=len(training_texts),
        testing_samples=len(testing_texts),
        benign_samples=int(class_counts.get(0, 0)),
        suspicious_samples=int(class_counts.get(1, 0)),
        model_path=destination,
        evaluation=evaluation,
    )


def main() -> None:
    """Run the training pipeline from the command line."""

    parser = argparse.ArgumentParser(
        description="Train the ToolFence ML action classifier."
    )

    parser.add_argument(
        "--dataset",
        type=Path,
        default=DEFAULT_DATASET_PATH,
        help="Path to the labelled CSV dataset.",
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_MODEL_PATH,
        help="Destination for the trained model.",
    )

    parser.add_argument(
        "--test-size",
        type=float,
        default=0.25,
        help="Fraction reserved for testing.",
    )

    parser.add_argument(
        "--random-state",
        type=int,
        default=42,
        help="Random seed for reproducibility.",
    )

    args = parser.parse_args()

    result = train_classifier(
        dataset_path=args.dataset,
        model_path=args.output,
        test_size=args.test_size,
        random_state=args.random_state,
    )

    print("\nToolFence model training completed.")
    print(f"Total samples:      {result.total_samples}")
    print(f"Training samples:   {result.training_samples}")
    print(f"Testing samples:    {result.testing_samples}")
    print(f"Benign samples:     {result.benign_samples}")
    print(f"Suspicious samples: {result.suspicious_samples}")
    print(f"Saved model:        {result.model_path}")
    print("\nEvaluation Metrics:")
    print(f"Accuracy:           {result.evaluation.accuracy:.4f}")
    print(f"Precision:          {result.evaluation.precision:.4f}")
    print(f"Recall:             {result.evaluation.recall:.4f}")
    print(f"F1-score:           {result.evaluation.f1_score:.4f}")
    print(f"False Positive Rate:{result.evaluation.false_positive_rate:.4f}")
    print(f"False Negative Rate:{result.evaluation.false_negative_rate:.4f}")

    print("\nConfusion Matrix:")
    for row in result.evaluation.confusion_matrix:
        print(row)


if __name__ == "__main__":
    main()
