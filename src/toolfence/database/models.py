"""SQLAlchemy models for ToolFence persistence."""

from datetime import UTC, datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    event,
)
from sqlalchemy.orm import Mapped, declarative_base, mapped_column
from sqlalchemy.schema import DDL

Base = declarative_base()


def utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""

    return datetime.now(UTC)


class ApprovalRecord(Base):
    """Persistent record binding human approval to one exact action."""

    __tablename__ = "approvals"

    __table_args__ = (
        CheckConstraint(
            "status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED', 'CONSUMED')",
            name="ck_approval_status",
        ),
        CheckConstraint(
            "length(parameters_sha256) = 64",
            name="ck_approval_parameter_hash_length",
        ),
        CheckConstraint(
            "length(approval_id) = 64",
            name="ck_approval_token_hash_length",
        ),
        CheckConstraint(
            "expires_at > created_at",
            name="ck_approval_expiration",
        ),
        Index("ix_approvals_agent_status", "agent_id", "status"),
        Index("ix_approvals_expiration", "expires_at"),
    )

    # SHA-256 digest of the random bearer token, never the raw token.
    approval_id: Mapped[str] = mapped_column(String(64), primary_key=True)

    request_id: Mapped[str] = mapped_column(
        String(36),
        nullable=False,
        unique=True,
    )

    agent_id: Mapped[str] = mapped_column(String(128), nullable=False)
    tool_name: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(String(256), nullable=False)

    # Never store original action parameters in the approval record.
    parameters_sha256: Mapped[str] = mapped_column(String(64), nullable=False)

    status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="PENDING",
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )

    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    reviewed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    reviewed_by: Mapped[str | None] = mapped_column(
        String(128),
        nullable=True,
    )

    version: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=1,
    )


class ApprovalEvent(Base):
    """Append-only audit event for an approval lifecycle transition."""

    __tablename__ = "approval_events"

    __table_args__ = (
        CheckConstraint(
            "event_type IN ('CREATED', 'APPROVED', 'REJECTED', 'EXPIRED', 'CONSUMED')",
            name="ck_approval_event_type",
        ),
        Index("ix_approval_events_approval_id", "approval_id"),
    )

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        autoincrement=True,
    )

    approval_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("approvals.approval_id", ondelete="RESTRICT"),
        nullable=False,
    )

    event_type: Mapped[str] = mapped_column(String(16), nullable=False)

    actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)

    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )

    detail: Mapped[str | None] = mapped_column(String(500), nullable=True)


# SQLite-level protection against modification or deletion of audit events.
event.listen(
    ApprovalEvent.__table__,
    "after_create",
    DDL(
        """
        CREATE TRIGGER IF NOT EXISTS approval_events_no_update
        BEFORE UPDATE ON approval_events
        BEGIN
            SELECT RAISE(ABORT, 'Approval events are immutable');
        END;
        """
    ).execute_if(dialect="sqlite"),
)

event.listen(
    ApprovalEvent.__table__,
    "after_create",
    DDL(
        """
        CREATE TRIGGER IF NOT EXISTS approval_events_no_delete
        BEFORE DELETE ON approval_events
        BEGIN
            SELECT RAISE(ABORT, 'Approval events are immutable');
        END;
        """
    ).execute_if(dialect="sqlite"),
)


class ExecutionAuditEvent(Base):
    """Append-only audit event for a protected execution attempt."""

    __tablename__ = "execution_audit_events"

    __table_args__ = (
        CheckConstraint(
            """
            event_type IN (
                'EXECUTION_ATTEMPT',
                'EXECUTION_SUCCEEDED',
                'EXECUTION_FAILED',
                'EXECUTION_DENIED'
            )
            """,
            name="ck_execution_audit_event_type",
        ),
        CheckConstraint(
            "length(parameters_sha256) = 64",
            name="ck_execution_audit_parameter_hash",
        ),
        Index("ix_execution_audit_request_id", "request_id"),
        Index("ix_execution_audit_agent_time", "agent_id", "occurred_at"),
    )

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        autoincrement=True,
    )

    request_id: Mapped[str] = mapped_column(String(36), nullable=False)
    agent_id: Mapped[str] = mapped_column(String(128), nullable=False)
    tool_name: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(String(256), nullable=False)

    event_type: Mapped[str] = mapped_column(String(32), nullable=False)

    original_decision: Mapped[str] = mapped_column(String(16), nullable=False)
    final_decision: Mapped[str] = mapped_column(String(16), nullable=False)

    parameters_sha256: Mapped[str] = mapped_column(String(64), nullable=False)

    result_sha256: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )

    reviewer_id: Mapped[str | None] = mapped_column(
        String(128),
        nullable=True,
    )

    error_code: Mapped[str | None] = mapped_column(
        String(100),
        nullable=True,
    )

    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )


event.listen(
    ExecutionAuditEvent.__table__,
    "after_create",
    DDL(
        """
        CREATE TRIGGER IF NOT EXISTS execution_audit_no_update
        BEFORE UPDATE ON execution_audit_events
        BEGIN
            SELECT RAISE(ABORT, 'Execution audit events are immutable');
        END;
        """
    ).execute_if(dialect="sqlite"),
)

event.listen(
    ExecutionAuditEvent.__table__,
    "after_create",
    DDL(
        """
        CREATE TRIGGER IF NOT EXISTS execution_audit_no_delete
        BEFORE DELETE ON execution_audit_events
        BEGIN
            SELECT RAISE(ABORT, 'Execution audit events are immutable');
        END;
        """
    ).execute_if(dialect="sqlite"),
)
