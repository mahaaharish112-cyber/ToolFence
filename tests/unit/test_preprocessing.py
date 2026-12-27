"""Tests for ToolFence ML preprocessing."""

import pytest

from toolfence.core.models import ActionRequest
from toolfence.ml.preprocessing import (
    MAX_TEXT_LENGTH,
    normalize_text,
    request_to_text,
)


def test_normalize_text_removes_extra_whitespace() -> None:
    result = normalize_text("  hello   world \n test  ")

    assert result == "hello world test"


def test_normalize_text_rejects_non_string() -> None:
    with pytest.raises(TypeError):
        normalize_text(123)  # type: ignore[arg-type]


def test_request_to_text_includes_tool_action_and_parameters() -> None:
    request = ActionRequest(
        agent_id="agent-1",
        tool_name="filesystem",
        action="read_file",
        parameters={"path": "README.md"},
    )

    result = request_to_text(request)

    assert "tool: filesystem" in result
    assert "action: read_file" in result
    assert "README.md" in result


def test_request_to_text_is_deterministic() -> None:
    request = ActionRequest(
        agent_id="agent-1",
        tool_name="filesystem",
        action="read_file",
        parameters={"path": "README.md"},
    )

    assert request_to_text(request) == request_to_text(request)


def test_request_to_text_excludes_agent_identity() -> None:
    request = ActionRequest(
        agent_id="private-agent-123",
        tool_name="filesystem",
        action="read_file",
        parameters={"path": "README.md"},
    )

    result = request_to_text(request)

    assert "private-agent-123" not in result


def test_request_to_text_enforces_length_limit() -> None:
    request = ActionRequest(
        agent_id="agent-1",
        tool_name="filesystem",
        action="read_file",
        parameters={"content": "A" * 10000},
    )

    result = request_to_text(request)

    assert len(result) == MAX_TEXT_LENGTH


def test_request_to_text_rejects_invalid_request() -> None:
    with pytest.raises(TypeError):
        request_to_text("invalid")  # type: ignore[arg-type]
