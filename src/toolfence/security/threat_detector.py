"""Deterministic detector for dangerous command patterns."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from toolfence.core.enums import Severity, SignalSource
from toolfence.core.models import ActionRequest, RiskSignal


class ThreatDetector:
    """Detect potentially dangerous command patterns in agent requests.

    The detector analyzes request content without executing commands.

    Incomplete scans generate a critical signal. A caller must never
    interpret an incomplete scan as evidence that a request is safe.
    """

    MAX_STRING_LENGTH = 4096
    MAX_SCANNED_STRINGS = 100
    MAX_NESTING_DEPTH = 5

    RULES = (
        (
            "destructive filesystem operation",
            re.compile(
                r"\b(?:rm|rmdir)\b"
                r"(?=[^;\n|]{0,200}"
                r"(?:\s--recursive\b|\s-[a-zA-Z]*r[a-zA-Z]*(?=\s|$)))"
                r"(?=[^;\n|]{0,200}"
                r"(?:\s--force\b|\s-[a-zA-Z]*f[a-zA-Z]*(?=\s|$)))"
                r"[^;\n|]{0,200}",
                re.IGNORECASE,
            ),
            Severity.CRITICAL,
            95,
        ),
        (
            "disk formatting or partition modification",
            re.compile(
                r"\b(?:mkfs(?:\.[a-z0-9_-]+)?|fdisk|parted)\b",
                re.IGNORECASE,
            ),
            Severity.CRITICAL,
            95,
        ),
        (
            "direct disk-writing operation",
            re.compile(
                r"\bdd\b(?=[^;\n|]{0,300}\bof\s*=\s*/dev/)",
                re.IGNORECASE,
            ),
            Severity.CRITICAL,
            95,
        ),
        (
            "system shutdown or reboot command",
            re.compile(
                r"\b(?:shutdown|reboot|poweroff|halt)\b",
                re.IGNORECASE,
            ),
            Severity.HIGH,
            75,
        ),
        (
            "privilege-escalation command",
            re.compile(
                r"\bsudo\s+(?:-n\s+)?[a-z0-9_./-]+",
                re.IGNORECASE,
            ),
            Severity.HIGH,
            70,
        ),
        (
            "download-and-execute command pattern",
            re.compile(
                r"\b(?:curl|wget)\b"
                r"[^\n|]{0,500}\|\s*(?:sh|bash)\b",
                re.IGNORECASE,
            ),
            Severity.CRITICAL,
            95,
        ),
    )

    def detect(self, request: ActionRequest) -> tuple[RiskSignal, ...]:
        """Inspect request content and return detected risk signals."""

        text_values, scan_incomplete = self._collect_text_values(request)

        signals: list[RiskSignal] = []

        for category, pattern, severity, score in self.RULES:
            detected = any(pattern.search(text) for text in text_values)

            if detected:
                signals.append(
                    RiskSignal(
                        source=SignalSource.THREAT_DETECTOR,
                        severity=severity,
                        score=score,
                        description=(f"Potentially dangerous {category} detected."),
                    )
                )

        if scan_incomplete:
            signals.append(
                RiskSignal(
                    source=SignalSource.THREAT_DETECTOR,
                    severity=Severity.CRITICAL,
                    score=100,
                    description=(
                        "Request inspection was incomplete because a "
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

        def collect(value: Any, depth: int) -> None:
            """Collect nested strings while enforcing resource limits."""

            nonlocal incomplete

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
                    if len(values) >= self.MAX_SCANNED_STRINGS:
                        incomplete = True
                        break

                    if isinstance(key, str):
                        collect(key, depth + 1)

                    if len(values) >= self.MAX_SCANNED_STRINGS:
                        incomplete = True
                        break

                    collect(nested_value, depth + 1)

            elif isinstance(value, (list, tuple)):
                for nested_value in value:
                    if len(values) >= self.MAX_SCANNED_STRINGS:
                        incomplete = True
                        break

                    collect(nested_value, depth + 1)

        collect(request.parameters, depth=0)

        return values, incomplete
