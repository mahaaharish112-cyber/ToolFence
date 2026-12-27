"""Lightweight TF-IDF and Logistic Regression classifier for ToolFence."""

from __future__ import annotations

from collections.abc import Iterable
from numbers import Integral

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.utils.validation import check_is_fitted


class ActionClassifier:
    """Classify agent actions as benign or suspicious.

    Labels:
        0: Benign
        1: Suspicious

    This classifier provides supplementary ML predictions. It does not
    make authorization decisions or replace deterministic security checks.
    """

    BENIGN = 0
    SUSPICIOUS = 1

    def __init__(self, random_state: int = 42) -> None:
        if isinstance(random_state, bool) or not isinstance(random_state, int):
            raise TypeError("random_state must be an integer.")

        self.vectorizer = TfidfVectorizer(
            lowercase=True,
            ngram_range=(1, 2),
            max_features=5000,
            sublinear_tf=True,
        )

        self.model = LogisticRegression(
            class_weight="balanced",
            max_iter=1000,
            random_state=random_state,
        )

    @staticmethod
    def _validate_texts(texts: Iterable[str]) -> tuple[str, ...]:
        """Validate and materialize text inputs."""

        if isinstance(texts, str):
            raise TypeError("Expected an iterable of strings, not a single string.")

        try:
            values = tuple(texts)
        except TypeError as exc:
            raise TypeError("Texts must be an iterable of strings.") from exc

        if not values:
            raise ValueError("At least one text sample is required.")

        for text in values:
            if not isinstance(text, str):
                raise TypeError("Every text sample must be a string.")

            if not text.strip():
                raise ValueError("Text samples cannot be empty.")

        return values

    @staticmethod
    def _validate_labels(labels: Iterable[int]) -> tuple[int, ...]:
        """Validate binary classification labels."""

        try:
            values = tuple(labels)
        except TypeError as exc:
            raise TypeError("Labels must be an iterable of integers.") from exc

        if not values:
            raise ValueError("At least one label is required.")

        validated: list[int] = []

        for label in values:
            if isinstance(label, bool) or not isinstance(label, Integral):
                raise TypeError("Labels must be integers: 0 or 1.")

            if int(label) not in {ActionClassifier.BENIGN, ActionClassifier.SUSPICIOUS}:
                raise ValueError("Labels must contain only 0 or 1.")

            validated.append(int(label))

        return tuple(validated)

    def fit(
        self,
        texts: Iterable[str],
        labels: Iterable[int],
    ) -> ActionClassifier:
        """Train the classifier using labelled text samples."""

        validated_texts = self._validate_texts(texts)
        validated_labels = self._validate_labels(labels)

        if len(validated_texts) != len(validated_labels):
            raise ValueError("Texts and labels must have equal lengths.")

        if len(set(validated_labels)) != 2:
            raise ValueError("Training requires both benign and suspicious classes.")

        features = self.vectorizer.fit_transform(validated_texts)
        self.model.fit(features, validated_labels)

        return self

    def predict(self, texts: Iterable[str]) -> tuple[int, ...]:
        """Predict class labels for text samples."""

        validated_texts = self._validate_texts(texts)
        check_is_fitted(self.model)

        features = self.vectorizer.transform(validated_texts)
        predictions = self.model.predict(features)

        return tuple(int(label) for label in predictions)

    def predict_proba(
        self,
        texts: Iterable[str],
    ) -> tuple[tuple[float, ...], ...]:
        """Return class probabilities for each text sample."""

        validated_texts = self._validate_texts(texts)
        check_is_fitted(self.model)

        features = self.vectorizer.transform(validated_texts)
        probabilities = self.model.predict_proba(features)

        return tuple(
            tuple(float(probability) for probability in row) for row in probabilities
        )

    def predict_suspicious_probability(
        self,
        texts: Iterable[str],
    ) -> tuple[float, ...]:
        """Return the probability of the suspicious class."""

        probabilities = self.predict_proba(texts)

        suspicious_index = tuple(self.model.classes_).index(self.SUSPICIOUS)

        return tuple(row[suspicious_index] for row in probabilities)
