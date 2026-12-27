"""Enumeration definitions for ToolFence."""

from enum import StrEnum


class Decision(StrEnum):
    """Possible security decisions."""

    ALLOW = "ALLOW"
    REVIEW = "REVIEW"
    BLOCK = "BLOCK"


class Severity(StrEnum):
    """Threat severity levels."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Environment(StrEnum):
    """Application execution environments."""

    DEVELOPMENT = "development"
    TESTING = "testing"
    PRODUCTION = "production"


class SignalSource(StrEnum):
    """Sources that contribute to security risk assessment."""

    POLICY = "policy"
    THREAT_DETECTOR = "threat_detector"
    PROMPT_INJECTION = "prompt_injection"
    SECRET_DETECTOR = "secret_detector"
    BEHAVIORAL = "behavioral"
    MACHINE_LEARNING = "machine_learning"
