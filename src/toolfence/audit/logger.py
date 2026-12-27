"""Persistent, append-only audit logging for protected execution."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy.exc import SQLAlchemyError

from toolfence.core.enums import Decision
from toolfence.core.models import ActionRequest
from toolfence.database.connection import Database
from toolfence.database.models import ExecutionAuditEvent


class AuditError(Exception):
    """Base exception for execution audit failures."""


class AuditValidationError(AuditError):
    """Raised when audit event data is invalid."""


class AuditStorageError(AuditError):
    """Raised when an audit event cannot be persisted."""


class ExecutionAuditLogger:
    """Persist security-relevant execution events without sensitive payloads.

    Raw parameters, approval tokens, tool results and exception messages
    are never persisted.
    """

    MAX_PARAMETER_BYTES = 65_536

    ALLOWED_EVENTS = frozenset(
        {
            "EXECUTION_ATTEMPT",
            "EXECUTION_SUCCEEDED",
            "EXECUTION_FAILED",
            "EXECUTION_DENIED",
        }
    )

    def __init__(self, database: Database) -> None:
        self.database = database

    @classmethod
    def _parameter_digest(cls, parameters: dict[str, Any]) -> str:
        """Return a bounded, deterministic parameter digest."""

        if not isinstance(parameters, dict):
            raise AuditValidationError("Parameters must be an object.")

        try:
            canonical = json.dumps(
                parameters,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8")
        except (TypeError, ValueError, UnicodeError) as exc:
            raise AuditValidationError(
                "Parameters cannot be safely serialized."
            ) from exc

        if len(canonical) > cls.MAX_PARAMETER_BYTES:
            raise AuditValidationError("Parameters exceed the audit size limit.")

        return hashlib.sha256(canonical).hexdigest()

    @staticmethod
    def _validate_identifier(value: str, maximum: int, field: str) -> str:
        if (
            not isinstance(value, str)
            or not value
            or len(value) > maximum
            or value != value.strip()
            or any(ord(character) < 32 for character in value)
        ):
            raise AuditValidationError(f"Invalid {field}.")

        return value

    def record(
        self,
        *,
        request: ActionRequest,
        event_type: str,
        original_decision: Decision,
        final_decision: Decision,
        reviewer_id: str | None = None,
        result_sha256: str | None = None,
        error_code: str | None = None,
    ) -> None:
        """Persist one execution lifecycle event.

        Only hashes and bounded metadata are stored.
        """

        if event_type not in self.ALLOWED_EVENTS:
            raise AuditValidationError("Unsupported audit event type.")

        if not isinstance(original_decision, Decision):
            raise AuditValidationError("Invalid original decision.")

        if not isinstance(final_decision, Decision):
            raise AuditValidationError("Invalid final decision.")

        if reviewer_id is not None:
            reviewer_id = self._validate_identifier(
                reviewer_id,
                128,
                "reviewer identity",
            )

        if result_sha256 is not None:
            if (
                not isinstance(result_sha256, str)
                or len(result_sha256) != 64
                or any(c not in "0123456789abcdef" for c in result_sha256)
            ):
                raise AuditValidationError("Invalid result digest.")

        if error_code is not None:
            error_code = self._validate_identifier(
                error_code,
                100,
                "error code",
            )

        parameter_hash = self._parameter_digest(request.parameters)

        record = ExecutionAuditEvent(
            request_id=str(UUID(str(request.request_id))),
            agent_id=self._validate_identifier(request.agent_id, 128, "agent ID"),
            tool_name=self._validate_identifier(request.tool_name, 128, "tool name"),
            action=self._validate_identifier(request.action, 256, "action"),
            event_type=event_type,
            original_decision=original_decision.value,
            final_decision=final_decision.value,
            parameters_sha256=parameter_hash,
            result_sha256=result_sha256,
            reviewer_id=reviewer_id,
            error_code=error_code,
            occurred_at=datetime.now(UTC),
        )

        try:
            with self.database.session_scope() as session:
                session.add(record)
        except SQLAlchemyError as exc:
            raise AuditStorageError(
                "Execution audit event could not be persisted."
            ) from exc
