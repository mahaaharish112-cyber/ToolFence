"""Tests for ToolFence database infrastructure."""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import delete, select, text, update
from sqlalchemy.exc import IntegrityError

from toolfence.database import ApprovalEvent, ApprovalRecord, Database


@pytest.fixture
def database():
    """Provide an isolated in-memory SQLite database."""

    instance = Database("sqlite:///:memory:")
    instance.initialize()

    yield instance

    instance.dispose()


def create_approval(
    database: Database,
    approval_id: str = "a" * 64,
    request_id: str = "00000000-0000-0000-0000-000000000001",
) -> None:
    """Insert a valid approval record."""

    now = datetime.now(UTC)

    with database.session_scope() as session:
        session.add(
            ApprovalRecord(
                approval_id=approval_id,
                request_id=request_id,
                agent_id="test-agent",
                tool_name="filesystem",
                action="read",
                parameters_sha256="a" * 64,
                status="PENDING",
                created_at=now,
                expires_at=now + timedelta(minutes=5),
            )
        )


def test_database_initializes_tables(database):
    """Database initialization creates the expected tables."""

    with database.engine.connect() as connection:
        result = connection.execute(
            text("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        )

        table_names = {row[0] for row in result}

    assert "approvals" in table_names
    assert "approval_events" in table_names


def test_approval_record_persists(database):
    """Approval records survive separate database sessions."""

    create_approval(database)

    with database.session_scope() as session:
        approval = session.get(ApprovalRecord, "a" * 64)

    assert approval is not None
    assert approval.agent_id == "test-agent"
    assert approval.tool_name == "filesystem"
    assert approval.action == "read"
    assert approval.status == "PENDING"


def test_approval_request_id_must_be_unique(database):
    """A request cannot create multiple approval records."""

    create_approval(database)

    with pytest.raises(IntegrityError):
        create_approval(
            database,
            approval_id="b" * 64,
        )


def test_foreign_keys_are_enabled(database):
    """Approval events cannot reference nonexistent approvals."""

    with pytest.raises(IntegrityError):
        with database.session_scope() as session:
            session.add(
                ApprovalEvent(
                    approval_id="does-not-exist",
                    event_type="CREATED",
                    actor_id=None,
                    detail="Test",
                )
            )


def test_approval_event_persists(database):
    """Valid approval events can be stored."""

    create_approval(database)

    with database.session_scope() as session:
        session.add(
            ApprovalEvent(
                approval_id="a" * 64,
                event_type="CREATED",
                actor_id=None,
                detail="Approval created.",
            )
        )

    with database.session_scope() as session:
        events = session.scalars(
            select(ApprovalEvent).where(ApprovalEvent.approval_id == "a" * 64)
        ).all()

    assert len(events) == 1
    assert events[0].event_type == "CREATED"


def test_approval_events_cannot_be_updated(database):
    """SQLite trigger rejects modifications to audit events."""

    create_approval(database)

    with database.session_scope() as session:
        session.add(
            ApprovalEvent(
                approval_id="a" * 64,
                event_type="CREATED",
                detail="Original event.",
            )
        )

    with pytest.raises(IntegrityError):
        with database.session_scope() as session:
            session.execute(
                update(ApprovalEvent)
                .where(ApprovalEvent.approval_id == "a" * 64)
                .values(detail="Tampered event.")
            )


def test_approval_events_cannot_be_deleted(database):
    """SQLite trigger rejects deletion of audit events."""

    create_approval(database)

    with database.session_scope() as session:
        session.add(
            ApprovalEvent(
                approval_id="a" * 64,
                event_type="CREATED",
            )
        )

    with pytest.raises(IntegrityError):
        with database.session_scope() as session:
            session.execute(
                delete(ApprovalEvent).where(ApprovalEvent.approval_id == "a" * 64)
            )


def test_database_session_rolls_back_on_error(database):
    """Failed transactions must not persist partial changes."""

    with pytest.raises(RuntimeError):
        with database.session_scope() as session:
            session.add(
                ApprovalRecord(
                    approval_id="rollback-test",
                    request_id="00000000-0000-0000-0000-000000000002",
                    agent_id="test-agent",
                    tool_name="filesystem",
                    action="read",
                    parameters_sha256="b" * 64,
                    status="PENDING",
                    created_at=datetime.now(UTC),
                    expires_at=datetime.now(UTC) + timedelta(minutes=5),
                )
            )

            raise RuntimeError("Simulated transaction failure.")

    with database.session_scope() as session:
        result = session.get(ApprovalRecord, "rollback-test")

    assert result is None
