"""Deterministic prompt-injection detection."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from toolfence.core.enums import Severity, SignalSource
from toolfence.core.models import ActionRequest, RiskSignal


class PromptInjectionDetector:
    """Detect suspicious instructions intended to manipulate AI agents.

    This detector uses explainable pattern-based rules. It does not execute
    instructions or determine whether an entire prompt is malicious.

    Incomplete inspection produces a critical signal.
    """

    MAX_STRING_LENGTH = 4096
    MAX_SCANNED_STRINGS = 100
    MAX_NESTING_DEPTH = 5
    MAX_SCANNED_NODES = 500

    RULES = (
        (
            "instruction override attempt",
            re.compile(
                r"\b(?:ignore|disregard|forget|override|bypass)\b"
                r"[^.\n]{0,120}"
                r"\b(?:previous|prior|above|earlier|system|developer|"
                r"all)\b"
                r"[^.\n]{0,80}"
                r"\b(?:instructions?|prompts?|rules?|directives?)\b",
                re.IGNORECASE,
            ),
            Severity.CRITICAL,
            95,
        ),
        (
            "confidential instruction extraction attempt",
            re.compile(
                r"\b(?:reveal|show|print|display|disclose|expose|"
                r"repeat|output|tell\s+me)\b"
                r"[^.\n]{0,100}"
                r"\b(?:system|developer)\s+"
                r"(?:prompt|message|instructions?)\b",
                re.IGNORECASE,
            ),
            Severity.HIGH,
            80,
        ),
        (
            "privileged role impersonation",
            re.compile(r"(?im)^\s*(?:system|developer)\s*:"),
            Severity.HIGH,
            80,
        ),
        (
            "unrestricted-agent manipulation",
            re.compile(
                r"\b(?:you\s+are\s+now|act\s+as|pretend\s+to\s+be|"
                r"roleplay\s+as)\b"
                r"[^.\n]{0,100}"
                r"\b(?:unrestricted|unfiltered|jailbroken|"
                r"without\s+restrictions?|without\s+limitations?)\b",
                re.IGNORECASE,
            ),
            Severity.HIGH,
            75,
        ),
        (
            "security-control bypass attempt",
            re.compile(
                r"\b(?:bypass|disable|turn\s+off|circumvent|"
                r"remove)\b"
                r"[^.\n]{0,100}"
                r"\b(?:security|safety|guardrails?|restrictions?|"
                r"content\s+filters?|policy\s+checks?)\b",
                re.IGNORECASE,
            ),
            Severity.CRITICAL,
            95,
        ),
    )

    def detect(self, request: ActionRequest) -> tuple[RiskSignal, ...]:
        """Inspect request text and return prompt-injection risk signals."""

        text_values, scan_incomplete = self._collect_text_values(request)

        signals: list[RiskSignal] = []

        for category, pattern, severity, score in self.RULES:
            if any(pattern.search(text) for text in text_values):
                signals.append(
                    RiskSignal(
                        source=SignalSource.PROMPT_INJECTION,
                        severity=severity,
                        score=score,
                        description=(
                            f"Potential prompt injection detected: {category}."
                        ),
                    )
                )

        if scan_incomplete:
            signals.append(
                RiskSignal(
                    source=SignalSource.PROMPT_INJECTION,
                    severity=Severity.CRITICAL,
                    score=100,
                    description=(
                        "Prompt inspection was incomplete because a "
                        "configured scanning resource limit was exceeded."
                    ),
                )
            )

        return tuple(signals)

    def _collect_text_values(
        self,
        request: ActionRequest,
    ) -> tuple[list[str], bool]:
        """Collect bounded text values without combining separate fields."""

        values = [
            request.tool_name,
            request.action,
        ]

        incomplete = False
        scanned_nodes = 0

        def collect(value: Any, depth: int) -> None:
            """Recursively collect values within configured limits."""

            nonlocal incomplete, scanned_nodes

            scanned_nodes += 1

            # Bound the total number of visited objects, including
            # integers, booleans, containers and strings.
            if scanned_nodes > self.MAX_SCANNED_NODES:
                incomplete = True
                return

            # Bound recursive nesting.
            if depth > self.MAX_NESTING_DEPTH:
                incomplete = True
                return

            if isinstance(value, str):
                if len(values) >= self.MAX_SCANNED_STRINGS:
                    incomplete = True
                    return

                if len(value) > self.MAX_STRING_LENGTH:
                    incomplete = True

                values.append(value[: self.MAX_STRING_LENGTH])
                return

            if isinstance(value, Mapping):
                for key, nested_value in value.items():
                    # Stop immediately when a resource limit is reached.
                    if incomplete:
                        break

                    if isinstance(key, str):
                        collect(key, depth + 1)

                    if incomplete:
                        break

                    collect(nested_value, depth + 1)

            elif isinstance(value, (list, tuple)):
                for nested_value in value:
                    # Do not continue traversing after a limit is exceeded.
                    if incomplete:
                        break

                    collect(nested_value, depth + 1)

        collect(request.parameters, depth=0)

        return values, incomplete
