"""Security and regression tests for the read-only ToolFence dashboard."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from dashboard.app import (
    build_read_only_database_url,
    load_dashboard_data,
)
from toolfence.database import (
    ApprovalEvent,
    ApprovalRecord,
    Database,
    ExecutionAuditEvent,
)


@pytest.fixture
def database():
    """Create an initialized in-memory database."""

    instance = Database("sqlite:///:memory:")
    instance.initialize()

    yield instance

    instance.dispose()


def add_execution_event(
    database,
    request_id,
    decision,
    event_type,
    *,
    agent_id="test-agent",
):
    """Insert one representative execution audit event."""

    with database.session_scope() as session:
        session.add(
            ExecutionAuditEvent(
                request_id=str(request_id),
                agent_id=agent_id,
                tool_name="demo",
                action="add",
                event_type=event_type,
                original_decision=decision,
                final_decision=decision,
                parameters_sha256="a" * 64,
                occurred_at=datetime.now(UTC),
            )
        )


def add_approval(database, status, index):
    """Insert an approval record and its corresponding lifecycle event."""

    now = datetime.now(UTC)
    approval_hash = str(index) * 64

    with database.session_scope() as session:
        session.add(
            ApprovalRecord(
                approval_id=approval_hash,
                request_id=str(uuid4()),
                agent_id="test-agent",
                tool_name="filesystem",
                action="read",
                parameters_sha256="b" * 64,
                status=status,
                created_at=now,
                expires_at=now + timedelta(minutes=5),
                reviewed_by=(
                    "reviewer-1"
                    if status in {"APPROVED", "REJECTED", "CONSUMED"}
                    else None
                ),
            )
        )
        session.flush()

        session.add(
            ApprovalEvent(
                approval_id=approval_hash,
                event_type=(
                    status
                    if status
                    in {
                        "APPROVED",
                        "REJECTED",
                        "EXPIRED",
                        "CONSUMED",
                    }
                    else "CREATED"
                ),
                actor_id="test-agent",
                occurred_at=now,
                detail="Approval request created.",
            )
        )


def test_empty_database_returns_zero_metrics(database):
    """An initialized but empty database produces valid zero-state data."""

    data = load_dashboard_data(database)

    assert data["execution_total"] == 0
    assert data["execution_events"] == []
    assert data["decision_counts"] == {}

    assert data["approval_total"] == 0
    assert data["approval_counts"] == {}
    assert data["latest_approvals"] == []
    assert data["approval_events"] == []


def test_execution_events_are_not_counted_as_separate_decisions(database):
    """Multiple lifecycle events for one request count as one decision."""

    request_id = uuid4()

    add_execution_event(
        database,
        request_id,
        "ALLOW",
        "EXECUTION_ATTEMPT",
    )
    add_execution_event(
        database,
        request_id,
        "ALLOW",
        "EXECUTION_SUCCEEDED",
    )

    data = load_dashboard_data(database)

    assert data["execution_total"] == 2
    assert data["decision_counts"] == {"ALLOW": 1}


def test_decision_counts_use_distinct_request_ids(database):
    """Decision statistics count requests, not audit-event rows."""

    allow_request_one = uuid4()
    allow_request_two = uuid4()
    review_request = uuid4()
    block_request = uuid4()

    add_execution_event(
        database,
        allow_request_one,
        "ALLOW",
        "EXECUTION_ATTEMPT",
    )
    add_execution_event(
        database,
        allow_request_one,
        "ALLOW",
        "EXECUTION_SUCCEEDED",
    )
    add_execution_event(
        database,
        allow_request_two,
        "ALLOW",
        "EXECUTION_ATTEMPT",
    )
    add_execution_event(
        database,
        review_request,
        "REVIEW",
        "EXECUTION_DENIED",
    )
    add_execution_event(
        database,
        block_request,
        "BLOCK",
        "EXECUTION_DENIED",
    )

    data = load_dashboard_data(database)

    assert data["execution_total"] == 5
    assert data["decision_counts"] == {
        "ALLOW": 2,
        "REVIEW": 1,
        "BLOCK": 1,
    }


def test_approval_status_counts_are_correct(database):
    """Dashboard approval metrics reflect persisted approval states."""

    add_approval(database, "PENDING", 1)
    add_approval(database, "APPROVED", 2)
    add_approval(database, "REJECTED", 3)
    add_approval(database, "CONSUMED", 4)

    data = load_dashboard_data(database)

    assert data["approval_total"] == 4
    assert data["approval_counts"] == {
        "PENDING": 1,
        "APPROVED": 1,
        "REJECTED": 1,
        "CONSUMED": 1,
    }

    assert len(data["latest_approvals"]) == 4
    assert len(data["approval_events"]) == 4


def test_dashboard_does_not_expose_sensitive_database_fields(database):
    """Dashboard output excludes hashes, tokens and raw action parameters."""

    request_id = uuid4()
    raw_parameter = "private-workspace-secret.txt"
    raw_token = "private-bearer-token-never-display"

    add_execution_event(
        database,
        request_id,
        "ALLOW",
        "EXECUTION_ATTEMPT",
    )

    now = datetime.now(UTC)
    approval_hash = "c" * 64
    parameter_hash = "d" * 64

    with database.session_scope() as session:
        session.add(
            ApprovalRecord(
                approval_id=approval_hash,
                request_id=str(uuid4()),
                agent_id="test-agent",
                tool_name="filesystem",
                action="read",
                parameters_sha256=parameter_hash,
                status="PENDING",
                created_at=now,
                expires_at=now + timedelta(minutes=5),
            )
        )

    data = load_dashboard_data(database)

    execution_row = data["execution_events"][0]
    approval_row = data["latest_approvals"][0]

    assert "parameters" not in execution_row
    assert "parameters_sha256" not in execution_row
    assert "result_sha256" not in execution_row

    assert "approval_id" not in approval_row
    assert "parameters_sha256" not in approval_row
    assert "token" not in approval_row

    serialized = repr(data)

    assert approval_hash not in serialized
    assert parameter_hash not in serialized
    assert raw_parameter not in serialized
    assert raw_token not in serialized


def test_approval_history_contains_only_expected_metadata(database):
    """Approval history contains event metadata, not bearer credentials."""

    add_approval(database, "APPROVED", 5)

    data = load_dashboard_data(database)

    event_row = data["approval_events"][0]

    assert set(event_row) == {
        "time",
        "event",
        "actor",
        "detail",
    }

    assert event_row["event"] == "APPROVED"
    assert event_row["detail"] == "Approval request created."


def test_missing_database_is_rejected_without_creating_file(tmp_path):
    """A missing database must not be silently created by the dashboard."""

    missing_path = tmp_path / "missing.db"
    database_url = f"sqlite:///{missing_path}"

    with pytest.raises(FileNotFoundError):
        build_read_only_database_url(database_url)

    assert not missing_path.exists()


def test_in_memory_database_is_rejected_for_dashboard():
    """The dashboard requires a persistent SQLite database."""

    with pytest.raises(ValueError):
        build_read_only_database_url("sqlite:///:memory:")


def test_non_sqlite_database_is_rejected():
    """Unsupported database backends must fail explicitly."""

    with pytest.raises(ValueError):
        build_read_only_database_url("postgresql://localhost/toolfence")


def test_dashboard_database_connection_is_read_only(tmp_path):
    """The dashboard connection must reject database modifications."""

    database_path = tmp_path / "toolfence.db"

    writable_database = Database(f"sqlite:///{database_path}")
    writable_database.initialize()
    writable_database.dispose()

    readonly_url = build_read_only_database_url(f"sqlite:///{database_path}")

    readonly_database = Database(readonly_url)

    try:
        with pytest.raises(OperationalError):
            with readonly_database.session_scope() as session:
                session.execute(
                    text("CREATE TABLE forbidden_dashboard_write (id INTEGER)")
                )
    finally:
        readonly_database.dispose()
