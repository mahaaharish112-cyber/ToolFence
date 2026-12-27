"""Preprocessing utilities for ToolFence machine-learning inputs."""

from __future__ import annotations

import json
import re

from toolfence.core.models import ActionRequest

MAX_TEXT_LENGTH = 8192


def normalize_text(text: str) -> str:
    """Normalize whitespace in input text."""

    if not isinstance(text, str):
        raise TypeError("Input text must be a string.")

    return re.sub(r"\s+", " ", text).strip()


def request_to_text(request: ActionRequest) -> str:
    """Convert an ActionRequest into deterministic ML input text.

    Request identifiers, timestamps and agent identities are deliberately
    excluded to reduce irrelevant features and identity-based leakage.
    """

    if not isinstance(request, ActionRequest):
        raise TypeError("Expected an ActionRequest instance.")

    parameters = json.dumps(
        request.parameters,
        sort_keys=True,
        ensure_ascii=True,
        default=str,
        separators=(",", ":"),
    )

    text = (
        f"tool: {request.tool_name} action: {request.action} parameters: {parameters}"
    )

    normalized = normalize_text(text)

    return normalized[:MAX_TEXT_LENGTH]
