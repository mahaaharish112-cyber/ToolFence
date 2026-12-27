"""Tests for ToolFence application runtime composition."""

from pathlib import Path

import pytest
from sqlalchemy import inspect

from toolfence.core.config import AppConfig
from toolfence.database.models import (
    ApprovalEvent,
    ApprovalRecord,
    ExecutionAuditEvent,
)
from toolfence.runtime import ToolFenceRuntime
from toolfence.security.permissions import AgentPermissions


class FakeReviewerAuthorizer:
    """Test-only reviewer authorization."""

    def is_authorized(self, reviewer_id: str) -> bool:
        return reviewer_id == "test-reviewer"


@pytest.fixture
def runtime(tmp_path: Path):
    """Create a runtime using an isolated SQLite database."""

    workspace = tmp_path / "workspace"
    workspace.mkdir()

    config = AppConfig(
        database_url=f"sqlite:///{tmp_path / 'runtime.db'}",
    )

    permissions = AgentPermissions(
        agent_id="test-agent",
        tool_permissions={
            "demo": frozenset({"add", "status"}),
        },
    )

    instance = ToolFenceRuntime.create(
        credentials={
            "test-api-key-" + "x" * 40: "test-agent",
        },
        policies={
            "test-agent": permissions,
        },
        workspace_root=workspace,
        reviewer_authorizer=FakeReviewerAuthorizer(),
        config=config,
    )

    try:
        yield instance
    finally:
        instance.close()


def test_runtime_initializes_database(runtime):
    tables = set(inspect(runtime.database.engine).get_table_names())

    assert {
        ApprovalRecord.__tablename__,
        ApprovalEvent.__tablename__,
        ExecutionAuditEvent.__tablename__,
    }.issubset(tables)


def test_runtime_shares_database_with_approval_manager(runtime):
    assert runtime.approval_manager.database is runtime.database


def test_runtime_shares_database_with_audit_logger(runtime):
    assert runtime.audit_logger.database is runtime.database


def test_runtime_constructs_safe_executor(runtime):
    assert runtime.executor.evaluator is runtime.evaluator

    assert runtime.executor.approval_manager is runtime.approval_manager

    assert runtime.executor.audit_logger is runtime.audit_logger


def test_runtime_creates_authenticated_gateway(runtime):
    assert runtime.app.title == "ToolFence Gateway"


def test_runtime_rejects_agent_without_policy(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    config = AppConfig(
        database_url=f"sqlite:///{tmp_path / 'runtime.db'}",
    )

    with pytest.raises(ValueError, match="explicit policy"):
        ToolFenceRuntime.create(
            credentials={
                "test-api-key-" + "x" * 40: "unknown-agent",
            },
            policies={},
            workspace_root=workspace,
            reviewer_authorizer=FakeReviewerAuthorizer(),
            config=config,
        )


def test_runtime_requires_reviewer_authorizer(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    permissions = AgentPermissions(
        agent_id="test-agent",
        tool_permissions={
            "demo": frozenset({"add"}),
        },
    )

    config = AppConfig(
        database_url=f"sqlite:///{tmp_path / 'runtime.db'}",
    )

    with pytest.raises(
        ValueError,
        match="reviewer authorizer",
    ):
        ToolFenceRuntime.create(
            credentials={
                "test-api-key-" + "x" * 40: "test-agent",
            },
            policies={
                "test-agent": permissions,
            },
            workspace_root=workspace,
            reviewer_authorizer=None,
            config=config,
        )


def test_runtime_close_is_idempotent(runtime):
    runtime.close()
    runtime.close()

    assert runtime._closed is True
