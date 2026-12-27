"""Harmless in-memory tools for demonstrating controlled execution."""

from collections.abc import Mapping
from typing import Any


def demo_add(parameters: Mapping[str, Any]) -> dict[str, int]:
    """Add two bounded integers without performing external operations."""

    if set(parameters) != {"left", "right"}:
        raise ValueError("Expected exactly two integer parameters.")

    left = parameters["left"]
    right = parameters["right"]

    if type(left) is not int or type(right) is not int:
        raise ValueError("Both operands must be integers.")

    if not -1_000_000_000 <= left <= 1_000_000_000:
        raise ValueError("Left operand is outside the permitted range.")

    if not -1_000_000_000 <= right <= 1_000_000_000:
        raise ValueError("Right operand is outside the permitted range.")

    return {"sum": left + right}


def demo_status(parameters: Mapping[str, Any]) -> dict[str, str]:
    """Return a static demonstration status."""

    if parameters:
        raise ValueError("This tool does not accept parameters.")

    return {
        "status": "operational",
        "service": "ToolFence",
    }


def build_demo_handlers():
    """Return the trusted demonstration handler registry."""

    return {
        ("demo", "add"): demo_add,
        ("demo", "status"): demo_status,
    }
