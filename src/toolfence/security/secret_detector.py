"""Deterministic secret and credential detection."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from toolfence.core.enums import Severity, SignalSource
from toolfence.core.models import ActionRequest, RiskSignal


class SecretDetector:
    """Detect potential credential and secret exposure in agent requests.

    Detection is pattern-based. It does not validate whether a credential
    is genuine or currently active.

    Matched secret values are never included in signal descriptions.

    Incomplete inspection produces a critical signal.
    """

    MAX_STRING_LENGTH = 4096
    MAX_SCANNED_STRINGS = 100
    MAX_NESTING_DEPTH = 5
    MAX_SCANNED_NODES = 500

    RULES = (
        (
            "private key material",
            re.compile(
                r"-----BEGIN "
                r"(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?"
                r"PRIVATE KEY-----",
                re.IGNORECASE,
            ),
            Severity.CRITICAL,
            100,
        ),
        (
            "AWS access key",
            re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
            Severity.CRITICAL,
            95,
        ),
        (
            "GitHub access token",
            re.compile(
                r"\b(?:gh[pousr]_[A-Za-z0-9]{30,255}"
                r"|github_pat_[A-Za-z0-9_]{50,255})\b"
            ),
            Severity.CRITICAL,
            95,
        ),
        (
            "API key",
            re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
            Severity.HIGH,
            85,
        ),
        (
            "bearer token",
            re.compile(
                r"\bBearer\s+[A-Za-z0-9._~+/=-]{20,}",
                re.IGNORECASE,
            ),
            Severity.HIGH,
            85,
        ),
        (
            "database connection credentials",
            re.compile(
                r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)"
                r"://[^:\s/@]+:[^@\s/]+@",
                re.IGNORECASE,
            ),
            Severity.CRITICAL,
            95,
        ),
        (
            "password assignment",
            re.compile(
                r"\b(?:password|passwd|pwd)\b"
                r"\s*[:=]\s*"
                r"""["']?"""
                r"(?!\s*(?:<[^>]+>|REDACTED|"
                r"\*{3,}|YOUR_[A-Z_]+)\b)"
                r"[^\s,;\"']{4,}",
                re.IGNORECASE,
            ),
            Severity.HIGH,
            85,
        ),
        (
            "API key or access token assignment",
            re.compile(
                r"\b(?:api[_-]?key|access[_-]?token|"
                r"secret[_-]?key|client[_-]?secret)\b"
                r"\s*[:=]\s*"
                r"""["']?"""
                r"(?!\s*(?:<[^>]+>|REDACTED|"
                r"\*{3,}|YOUR_[A-Z_]+)\b)"
                r"[A-Za-z0-9_./+=-]{8,}",
                re.IGNORECASE,
            ),
            Severity.HIGH,
            85,
        ),
    )

    def detect(self, request: ActionRequest) -> tuple[RiskSignal, ...]:
        """Inspect request content and return detected secret signals."""

        text_values, scan_incomplete = self._collect_text_values(request)

        signals: list[RiskSignal] = []

        for category, pattern, severity, score in self.RULES:
            if any(pattern.search(text) for text in text_values):
                signals.append(
                    RiskSignal(
                        source=SignalSource.SECRET_DETECTOR,
                        severity=severity,
                        score=score,
                        description=(
                            f"Potential secret exposure detected: {category}. "
                            "The matched value has been withheld."
                        ),
                    )
                )

        if scan_incomplete:
            signals.append(
                RiskSignal(
                    source=SignalSource.SECRET_DETECTOR,
                    severity=Severity.CRITICAL,
                    score=100,
                    description=(
                        "Secret inspection was incomplete because a "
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
            """Recursively collect strings within configured limits."""

            nonlocal incomplete, scanned_nodes

            scanned_nodes += 1

            if scanned_nodes > self.MAX_SCANNED_NODES:
                incomplete = True
                return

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
                    if incomplete:
                        break

                    if isinstance(key, str):
                        collect(key, depth + 1)

                    if incomplete:
                        break

                    collect(nested_value, depth + 1)

            elif isinstance(value, (list, tuple)):
                for nested_value in value:
                    if incomplete:
                        break

                    collect(nested_value, depth + 1)

        collect(request.parameters, depth=0)

        return values, incomplete
