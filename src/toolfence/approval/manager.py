"""Secure, persistent human approval lifecycle management."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol
from uuid import UUID

from sqlalchemy import update
from sqlalchemy.exc import SQLAlchemyError

from toolfence.core.enums import Decision
from toolfence.core.models import ActionRequest, SecurityDecision
from toolfence.database.connection import Database
from toolfence.database.models import ApprovalEvent, ApprovalRecord


class ApprovalError(Exception):
    """Base exception for approval lifecycle failures."""


class ApprovalNotFoundError(ApprovalError):
    """Raised when an approval token does not exist."""


class ApprovalStateError(ApprovalError):
    """Raised when an approval is in an invalid lifecycle state."""


class ApprovalExpiredError(ApprovalError):
    """Raised when an approval has expired."""


class ApprovalBindingError(ApprovalError):
    """Raised when an approval does not match the requested action."""


class ReviewerAuthorizationError(ApprovalError):
    """Raised when a reviewer is not authorized."""


class ApprovalStorageError(ApprovalError):
    """Raised when persistent approval storage fails."""


class ApprovalValidationError(ApprovalError):
    """Raised when approval input is invalid."""


class ReviewerAuthorizer(Protocol):
    """Trusted reviewer authorization interface."""

    def is_authorized(self, reviewer_id: str) -> bool:
        """Return whether the authenticated reviewer may review requests."""
        ...


@dataclass(frozen=True, slots=True)
class ApprovalReceipt:
    """Creation result containing the one-time bearer token."""

    approval_token: str
    request_id: UUID
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class ApprovalConsumption:
    """Result of atomically consuming an approved action."""

    request_id: UUID
    agent_id: str
    tool_name: str
    action: str
    parameters_sha256: str
    reviewer_id: str
    consumed_at: datetime


class ApprovalManager:
    """Manage exact-action approvals using persistent atomic transitions.

    The manager never executes actions.

    Reviewer identity must originate from a trusted authentication layer.
    The injected authorizer must verify that identity against trusted
    server-side reviewer credentials or policy.
    """

    MAX_PARAMETER_BYTES = 65_536
    MAX_PARAMETER_DEPTH = 20
    MAX_PARAMETER_NODES = 1_000

    def __init__(
        self,
        database: Database,
        reviewer_authorizer: ReviewerAuthorizer,
        default_ttl: timedelta = timedelta(minutes=5),
        maximum_ttl: timedelta = timedelta(hours=1),
    ) -> None:
        if default_ttl <= timedelta(0):
            raise ValueError("Default approval TTL must be positive.")

        if maximum_ttl <= timedelta(0):
            raise ValueError("Maximum approval TTL must be positive.")

        if default_ttl > maximum_ttl:
            raise ValueError("Default approval TTL exceeds maximum TTL.")

        self.database = database
        self.reviewer_authorizer = reviewer_authorizer
        self.default_ttl = default_ttl
        self.maximum_ttl = maximum_ttl

    @staticmethod
    def _now() -> datetime:
        """Return an aware UTC timestamp."""

        return datetime.now(UTC)

    @staticmethod
    def _normalize_datetime(value: datetime) -> datetime:
        """Normalize SQLite's potentially naive datetime to UTC."""

        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)

        return value.astimezone(UTC)

    @classmethod
    def _validate_json_value(
        cls,
        value: object,
        depth: int = 0,
        counter: list[int] | None = None,
    ) -> None:
        """Validate bounded JSON-compatible parameter values."""

        if counter is None:
            counter = [0]

        counter[0] += 1

        if counter[0] > cls.MAX_PARAMETER_NODES:
            raise ApprovalValidationError("Too many parameter values.")

        if depth > cls.MAX_PARAMETER_DEPTH:
            raise ApprovalValidationError("Parameter nesting is too deep.")

        if value is None or isinstance(value, (str, bool, int)):
            return

        if isinstance(value, float):
            if not math.isfinite(value):
                raise ApprovalValidationError(
                    "Non-finite numeric parameters are not supported."
                )
            return

        if isinstance(value, list):
            for item in value:
                cls._validate_json_value(item, depth + 1, counter)
            return

        if isinstance(value, dict):
            for key, item in value.items():
                if not isinstance(key, str):
                    raise ApprovalValidationError(
                        "Parameter object keys must be strings."
                    )
                cls._validate_json_value(key, depth + 1, counter)
                cls._validate_json_value(item, depth + 1, counter)
            return

        raise ApprovalValidationError(
            "Parameters must contain JSON-compatible values only."
        )

    @classmethod
    def _parameter_digest(cls, parameters: dict[str, object]) -> str:
        """Calculate a deterministic SHA-256 digest of action parameters."""

        if not isinstance(parameters, dict):
            raise ApprovalValidationError("Parameters must be an object.")

        cls._validate_json_value(parameters)

        try:
            canonical = json.dumps(
                parameters,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8")
        except (TypeError, ValueError, UnicodeError) as exc:
            raise ApprovalValidationError(
                "Parameters cannot be safely canonicalized."
            ) from exc

        if len(canonical) > cls.MAX_PARAMETER_BYTES:
            raise ApprovalValidationError("Parameters exceed the size limit.")

        return hashlib.sha256(canonical).hexdigest()

    @staticmethod
    def _token_digest(token: str) -> str:
        """Validate and hash a bearer token."""

        if not isinstance(token, str) or not 32 <= len(token) <= 128:
            raise ApprovalValidationError("Invalid approval token.")

        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    @staticmethod
    def _validate_reviewer_id(reviewer_id: str) -> str:
        """Validate an authenticated reviewer identifier."""

        if (
            not isinstance(reviewer_id, str)
            or not reviewer_id
            or len(reviewer_id) > 128
            or reviewer_id != reviewer_id.strip()
            or any(ord(character) < 32 for character in reviewer_id)
        ):
            raise ReviewerAuthorizationError("Invalid reviewer identity.")

        return reviewer_id

    def _authorize_reviewer(self, reviewer_id: str) -> str:
        """Authorize a reviewer using the injected trusted authorizer."""

        reviewer_id = self._validate_reviewer_id(reviewer_id)

        try:
            authorized = self.reviewer_authorizer.is_authorized(reviewer_id)
        except Exception as exc:
            raise ReviewerAuthorizationError(
                "Reviewer authorization could not be completed."
            ) from exc

        if authorized is not True:
            raise ReviewerAuthorizationError("Reviewer is not authorized.")

        return reviewer_id

    def create(
        self,
        request: ActionRequest,
        decision: SecurityDecision,
        ttl: timedelta | None = None,
    ) -> ApprovalReceipt:
        """Create an approval only for a matching REVIEW decision."""

        if decision.decision != Decision.REVIEW or not decision.requires_approval:
            raise ApprovalStateError(
                "Only REVIEW decisions requiring approval can be submitted."
            )

        if request.request_id != decision.request_id:
            raise ApprovalBindingError(
                "Request and security decision identifiers do not match."
            )

        lifetime = self.default_ttl if ttl is None else ttl

        if (
            not isinstance(lifetime, timedelta)
            or lifetime <= timedelta(0)
            or lifetime > self.maximum_ttl
        ):
            raise ApprovalValidationError("Invalid approval lifetime.")

        parameter_hash = self._parameter_digest(request.parameters)
        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

        now = self._now()
        expires_at = now + lifetime

        record = ApprovalRecord(
            approval_id=token_hash,
            request_id=str(request.request_id),
            agent_id=request.agent_id,
            tool_name=request.tool_name,
            action=request.action,
            parameters_sha256=parameter_hash,
            status="PENDING",
            created_at=now,
            expires_at=expires_at,
        )

        event_record = ApprovalEvent(
            approval_id=token_hash,
            event_type="CREATED",
            actor_id=request.agent_id,
            occurred_at=now,
            detail="Approval request created.",
        )

        try:
            with self.database.session_scope() as session:
                session.add(record)
                session.flush()

                session.add(event_record)
        except SQLAlchemyError as exc:
            raise ApprovalStorageError(
                "Approval creation could not be persisted."
            ) from exc

        return ApprovalReceipt(
            approval_token=raw_token,
            request_id=request.request_id,
            expires_at=expires_at,
        )

    def _transition(
        self,
        token: str,
        reviewer_id: str,
        target_status: str,
    ) -> None:
        """Atomically approve or reject a pending request."""

        if target_status not in {"APPROVED", "REJECTED"}:
            raise ApprovalValidationError("Invalid approval transition.")

        reviewer_id = self._authorize_reviewer(reviewer_id)
        token_hash = self._token_digest(token)
        now = self._now()

        expired = False

        try:
            with self.database.session_scope() as session:
                record = session.get(ApprovalRecord, token_hash)

                if record is None:
                    raise ApprovalNotFoundError("Approval does not exist.")

                if record.status != "PENDING":
                    raise ApprovalStateError(
                        f"Approval cannot transition from {record.status}."
                    )

                expires_at = self._normalize_datetime(record.expires_at)

                if expires_at <= now:
                    result = session.connection().execute(
                        update(ApprovalRecord)
                        .where(
                            ApprovalRecord.approval_id == token_hash,
                            ApprovalRecord.status == "PENDING",
                            ApprovalRecord.expires_at <= now,
                        )
                        .values(
                            status="EXPIRED",
                            version=ApprovalRecord.version + 1,
                        )
                    )

                    if result.rowcount == 1:
                        session.add(
                            ApprovalEvent(
                                approval_id=token_hash,
                                event_type="EXPIRED",
                                occurred_at=now,
                                detail="Approval expired before review.",
                            )
                        )

                    expired = True
                else:
                    result = session.connection().execute(
                        update(ApprovalRecord)
                        .where(
                            ApprovalRecord.approval_id == token_hash,
                            ApprovalRecord.status == "PENDING",
                            ApprovalRecord.expires_at > now,
                        )
                        .values(
                            status=target_status,
                            reviewed_at=now,
                            reviewed_by=reviewer_id,
                            version=ApprovalRecord.version + 1,
                        )
                    )

                    if result.rowcount != 1:
                        raise ApprovalStateError("Approval state changed concurrently.")

                    session.add(
                        ApprovalEvent(
                            approval_id=token_hash,
                            event_type=target_status,
                            actor_id=reviewer_id,
                            occurred_at=now,
                            detail=f"Approval {target_status.lower()}.",
                        )
                    )

        except SQLAlchemyError as exc:
            raise ApprovalStorageError(
                "Approval transition could not be persisted."
            ) from exc

        if expired:
            raise ApprovalExpiredError("Approval has expired.")

    def approve(self, token: str, reviewer_id: str) -> None:
        """Approve a pending request after reviewer authorization."""

        self._transition(token, reviewer_id, "APPROVED")

    def reject(self, token: str, reviewer_id: str) -> None:
        """Reject a pending request after reviewer authorization."""

        self._transition(token, reviewer_id, "REJECTED")

    def consume(
        self,
        token: str,
        request: ActionRequest,
    ) -> ApprovalConsumption:
        """Atomically consume an approval for the exact approved action.

        This method does not execute the action.
        """

        token_hash = self._token_digest(token)
        parameter_hash = self._parameter_digest(request.parameters)
        now = self._now()
        expired = False

        try:
            with self.database.session_scope() as session:
                record = session.get(ApprovalRecord, token_hash)

                if record is None:
                    raise ApprovalNotFoundError("Approval does not exist.")

                if (
                    record.request_id != str(request.request_id)
                    or record.agent_id != request.agent_id
                    or record.tool_name != request.tool_name
                    or record.action != request.action
                    or not hmac.compare_digest(
                        record.parameters_sha256,
                        parameter_hash,
                    )
                ):
                    raise ApprovalBindingError(
                        "Approval does not match this exact action."
                    )

                if record.status != "APPROVED":
                    raise ApprovalStateError(
                        f"Approval cannot be consumed from {record.status}."
                    )

                expires_at = self._normalize_datetime(record.expires_at)

                if expires_at <= now:
                    result = session.connection().execute(
                        update(ApprovalRecord)
                        .where(
                            ApprovalRecord.approval_id == token_hash,
                            ApprovalRecord.status == "APPROVED",
                            ApprovalRecord.expires_at <= now,
                        )
                        .values(
                            status="EXPIRED",
                            version=ApprovalRecord.version + 1,
                        )
                    )

                    if result.rowcount == 1:
                        session.add(
                            ApprovalEvent(
                                approval_id=token_hash,
                                event_type="EXPIRED",
                                occurred_at=now,
                                detail="Approved action expired before consumption.",
                            )
                        )

                    expired = True
                else:
                    result = session.connection().execute(
                        update(ApprovalRecord)
                        .where(
                            ApprovalRecord.approval_id == token_hash,
                            ApprovalRecord.status == "APPROVED",
                            ApprovalRecord.request_id == str(request.request_id),
                            ApprovalRecord.agent_id == request.agent_id,
                            ApprovalRecord.tool_name == request.tool_name,
                            ApprovalRecord.action == request.action,
                            ApprovalRecord.parameters_sha256 == parameter_hash,
                            ApprovalRecord.expires_at > now,
                        )
                        .values(
                            status="CONSUMED",
                            version=ApprovalRecord.version + 1,
                        )
                    )

                    if result.rowcount != 1:
                        raise ApprovalStateError(
                            "Approval was consumed or changed concurrently."
                        )

                    reviewer_id = record.reviewed_by

                    if reviewer_id is None:
                        raise ApprovalStorageError(
                            "Approved record has no reviewer identity."
                        )

                    session.add(
                        ApprovalEvent(
                            approval_id=token_hash,
                            event_type="CONSUMED",
                            actor_id=request.agent_id,
                            occurred_at=now,
                            detail="Approved action authorization consumed.",
                        )
                    )

                    consumption = ApprovalConsumption(
                        request_id=request.request_id,
                        agent_id=request.agent_id,
                        tool_name=request.tool_name,
                        action=request.action,
                        parameters_sha256=parameter_hash,
                        reviewer_id=reviewer_id,
                        consumed_at=now,
                    )

        except SQLAlchemyError as exc:
            raise ApprovalStorageError(
                "Approval consumption could not be persisted."
            ) from exc

        if expired:
            raise ApprovalExpiredError("Approved action has expired.")

        return consumption
