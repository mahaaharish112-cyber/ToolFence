"""Tests for persistent execution audit logging."""

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError

from toolfence.audit import (
    AuditValidationError,
    ExecutionAuditLogger,
)
from toolfence.core.enums import Decision
from toolfence.core.models import ActionRequest
from toolfence.database import Database, ExecutionAuditEvent


@pytest.fixture
def database():
    instance = Database("sqlite:///:memory:")
    instance.initialize()
    yield instance
    instance.dispose()


@pytest.fixture
def action_request():
    return ActionRequest(
        request_id=uuid4(),
        agent_id="agent-1",
        tool_name="demo",
        action="add",
        parameters={"left": 10, "right": 20},
        requested_at=datetime.now(UTC),
    )


@pytest.fixture
def logger(database):
    return ExecutionAuditLogger(database)


def test_audit_event_persists(database, logger, action_request):
    logger.record(
        request=action_request,
        event_type="EXECUTION_ATTEMPT",
        original_decision=Decision.ALLOW,
        final_decision=Decision.ALLOW,
    )

    with database.session_scope() as session:
        events = session.scalars(select(ExecutionAuditEvent)).all()

    assert len(events) == 1
    assert events[0].event_type == "EXECUTION_ATTEMPT"
    assert events[0].agent_id == "agent-1"
    assert events[0].parameters_sha256
    assert events[0].result_sha256 is None


def test_raw_parameters_are_not_persisted(database, logger, action_request):
    logger.record(
        request=action_request,
        event_type="EXECUTION_ATTEMPT",
        original_decision=Decision.ALLOW,
        final_decision=Decision.ALLOW,
    )

    with database.session_scope() as session:
        event = session.scalars(select(ExecutionAuditEvent)).one()

    assert not hasattr(event, "parameters")
    assert "left" not in event.__table__.columns


def test_audit_event_cannot_be_updated(database, logger, action_request):
    logger.record(
        request=action_request,
        event_type="EXECUTION_ATTEMPT",
        original_decision=Decision.ALLOW,
        final_decision=Decision.ALLOW,
    )

    with pytest.raises(IntegrityError):
        with database.session_scope() as session:
            session.execute(update(ExecutionAuditEvent).values(error_code="tampered"))


def test_audit_event_cannot_be_deleted(database, logger, action_request):
    logger.record(
        request=action_request,
        event_type="EXECUTION_ATTEMPT",
        original_decision=Decision.ALLOW,
        final_decision=Decision.ALLOW,
    )

    with pytest.raises(IntegrityError):
        with database.session_scope() as session:
            session.execute(delete(ExecutionAuditEvent))


def test_invalid_event_type_is_rejected(logger, action_request):
    with pytest.raises(AuditValidationError):
        logger.record(
            request=action_request,
            event_type="UNKNOWN",
            original_decision=Decision.ALLOW,
            final_decision=Decision.ALLOW,
        )


def test_invalid_result_hash_is_rejected(logger, action_request):
    with pytest.raises(AuditValidationError):
        logger.record(
            request=action_request,
            event_type="EXECUTION_SUCCEEDED",
            original_decision=Decision.ALLOW,
            final_decision=Decision.ALLOW,
            result_sha256="not-a-valid-hash",
        )


def test_audit_records_reviewer_identity(database, logger, action_request):
    logger.record(
        request=action_request,
        event_type="EXECUTION_SUCCEEDED",
        original_decision=Decision.REVIEW,
        final_decision=Decision.ALLOW,
        reviewer_id="reviewer-1",
    )

    with database.session_scope() as session:
        event = session.scalars(select(ExecutionAuditEvent)).one()

    assert event.reviewer_id == "reviewer-1"
    assert event.original_decision == "REVIEW"
    assert event.final_decision == "ALLOW"
