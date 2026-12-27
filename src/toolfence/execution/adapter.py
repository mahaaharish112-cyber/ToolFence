"""Restricted execution adapter with fresh authorization and audit logging."""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Protocol
from uuid import UUID

from toolfence.approval import ApprovalManager
from toolfence.audit import ExecutionAuditLogger
from toolfence.core.enums import Decision
from toolfence.core.models import ActionRequest, SecurityDecision


class EvaluatorProtocol(Protocol):
    """Interface for the security evaluator."""

    def evaluate(self, request: ActionRequest) -> SecurityDecision:
        """Evaluate the request again immediately before execution."""
        ...


ToolHandler = Callable[[Mapping[str, Any]], object]


@dataclass(frozen=True, slots=True)
class ExecutionResult:
    """Safe summary of an execution attempt."""

    request_id: UUID
    executed: bool
    decision: Decision
    result: object | None = None
    error_code: str | None = None
    audit_recorded: bool = False


class SafeExecutor:
    """Execute only trusted, explicitly registered synchronous handlers.

    This adapter does not execute shell commands, dynamically import code,
    or accept handlers supplied by agents.
    """

    MAX_JSON_BYTES = 65_536
    MAX_JSON_DEPTH = 20
    MAX_JSON_NODES = 1_000

    def __init__(
        self,
        *,
        evaluator: EvaluatorProtocol,
        approval_manager: ApprovalManager,
        audit_logger: ExecutionAuditLogger,
        handlers: Mapping[tuple[str, str], ToolHandler],
    ) -> None:
        if not isinstance(handlers, Mapping):
            raise TypeError("Handlers must be a mapping.")

        trusted_handlers: dict[tuple[str, str], ToolHandler] = {}

        for key, handler in handlers.items():
            if (
                not isinstance(key, tuple)
                or len(key) != 2
                or not all(
                    isinstance(part, str) and part and part == part.strip()
                    for part in key
                )
                or not callable(handler)
            ):
                raise ValueError("Invalid trusted handler registration.")

            if key in trusted_handlers:
                raise ValueError("Duplicate handler registration.")

            trusted_handlers[key] = handler

        self.evaluator = evaluator
        self.approval_manager = approval_manager
        self.audit_logger = audit_logger
        self.handlers = MappingProxyType(trusted_handlers)

    @classmethod
    def _validate_json(
        cls,
        value: object,
        *,
        max_bytes: int,
    ) -> bytes:
        """Validate bounded JSON data and return its canonical encoding."""

        counter = [0]
        active_containers: set[int] = set()

        def visit(item: object, depth: int) -> None:
            counter[0] += 1

            if counter[0] > cls.MAX_JSON_NODES:
                raise ValueError("JSON node limit exceeded.")

            if depth > cls.MAX_JSON_DEPTH:
                raise ValueError("JSON nesting limit exceeded.")

            if item is None or type(item) in (str, bool, int):
                return

            if type(item) is float:
                if not math.isfinite(item):
                    raise ValueError("Non-finite numbers are not allowed.")
                return

            if isinstance(item, dict):
                identity = id(item)

                if identity in active_containers:
                    raise ValueError("Circular JSON structures are not allowed.")

                active_containers.add(identity)

                try:
                    for key, child in item.items():
                        if type(key) is not str:
                            raise ValueError("JSON object keys must be strings.")

                        visit(key, depth + 1)
                        visit(child, depth + 1)
                finally:
                    active_containers.remove(identity)

                return

            if isinstance(item, list):
                identity = id(item)

                if identity in active_containers:
                    raise ValueError("Circular JSON structures are not allowed.")

                active_containers.add(identity)

                try:
                    for child in item:
                        visit(child, depth + 1)
                finally:
                    active_containers.remove(identity)

                return

            raise ValueError("Unsupported JSON value.")

        try:
            visit(value, 0)

            encoded = json.dumps(
                value,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8")

        except (
            TypeError,
            ValueError,
            UnicodeError,
            RecursionError,
            RuntimeError,
        ) as exc:
            raise ValueError("Data is not valid bounded JSON.") from exc

        if len(encoded) > max_bytes:
            raise ValueError("JSON byte limit exceeded.")

        return encoded

    @classmethod
    def _freeze(cls, value: object) -> object:
        """Create immutable copies of validated handler inputs."""

        if isinstance(value, dict):
            return MappingProxyType(
                {key: cls._freeze(child) for key, child in value.items()}
            )

        if isinstance(value, list):
            return tuple(cls._freeze(child) for child in value)

        return value

    def _record(
        self,
        *,
        request: ActionRequest,
        event_type: str,
        original_decision: Decision,
        final_decision: Decision,
        reviewer_id: str | None = None,
        result_sha256: str | None = None,
        error_code: str | None = None,
    ) -> bool:
        """Attempt to persist an audit event without exposing audit details."""

        try:
            self.audit_logger.record(
                request=request,
                event_type=event_type,
                original_decision=original_decision,
                final_decision=final_decision,
                reviewer_id=reviewer_id,
                result_sha256=result_sha256,
                error_code=error_code,
            )
        except Exception:
            return False

        return True

    def _deny(
        self,
        *,
        request: ActionRequest,
        original_decision: Decision,
        final_decision: Decision,
        error_code: str,
        reviewer_id: str | None = None,
    ) -> ExecutionResult:
        """Deny an action and attempt to record the denial."""

        recorded = self._record(
            request=request,
            event_type="EXECUTION_DENIED",
            original_decision=original_decision,
            final_decision=final_decision,
            reviewer_id=reviewer_id,
            error_code=error_code,
        )

        return ExecutionResult(
            request_id=request.request_id,
            executed=False,
            decision=final_decision,
            error_code=error_code if recorded else "AUDIT_FAILURE",
            audit_recorded=recorded,
        )

    def execute(
        self,
        request: ActionRequest,
        original_decision: SecurityDecision,
        approval_token: str | None = None,
    ) -> ExecutionResult:
        """Re-evaluate, authorize, audit and invoke one trusted handler."""

        if not isinstance(request, ActionRequest):
            raise TypeError("request must be an ActionRequest.")

        if not isinstance(original_decision, SecurityDecision):
            raise TypeError("original_decision must be a SecurityDecision.")

        if original_decision.request_id != request.request_id:
            return self._deny(
                request=request,
                original_decision=original_decision.decision,
                final_decision=Decision.BLOCK,
                error_code="DECISION_BINDING_MISMATCH",
            )

        original = original_decision.decision

        # A BLOCK can never be overridden by approval.
        if original == Decision.BLOCK:
            return self._deny(
                request=request,
                original_decision=original,
                final_decision=Decision.BLOCK,
                error_code="ORIGINAL_DECISION_BLOCKED",
            )

        # Approval tokens are only accepted for REVIEW decisions.
        if original == Decision.ALLOW and approval_token is not None:
            return self._deny(
                request=request,
                original_decision=original,
                final_decision=Decision.BLOCK,
                error_code="UNEXPECTED_APPROVAL_TOKEN",
            )

        if original == Decision.REVIEW and (
            not isinstance(approval_token, str) or not approval_token
        ):
            return self._deny(
                request=request,
                original_decision=original,
                final_decision=Decision.REVIEW,
                error_code="APPROVAL_REQUIRED",
            )

        # Validate parameters before evaluation, hashing or handler invocation.
        try:
            encoded_parameters = self._validate_json(
                request.parameters,
                max_bytes=self.MAX_JSON_BYTES,
            )
        except ValueError:
            # Invalid parameters cannot safely be passed to the audit
            # logger because it hashes the original parameter structure.
            # Reject without execution and explicitly report the audit gap.
            return ExecutionResult(
                request_id=request.request_id,
                executed=False,
                decision=Decision.BLOCK,
                error_code="INVALID_PARAMETERS",
                audit_recorded=False,
            )
        # Freeze the validated parameter snapshot for this execution.
        # Downstream components must not receive the caller's original
        # mutable parameter dictionary.
        request = request.model_copy(
            update={"parameters": json.loads(encoded_parameters.decode("utf-8"))}
        )

        # Resolve only a handler registered by trusted application code.
        handler = self.handlers.get((request.tool_name, request.action))

        if handler is None:
            return self._deny(
                request=request,
                original_decision=original,
                final_decision=Decision.BLOCK,
                error_code="HANDLER_NOT_REGISTERED",
            )

        # Re-evaluate the exact request immediately before execution.
        try:
            evaluation_request = request.model_copy(
                update={"parameters": json.loads(encoded_parameters.decode("utf-8"))}
            )

            fresh_decision = self.evaluator.evaluate(evaluation_request)

            if (
                not isinstance(fresh_decision, SecurityDecision)
                or fresh_decision.request_id != request.request_id
            ):
                raise ValueError("Invalid fresh security decision.")

        except Exception:
            return self._deny(
                request=request,
                original_decision=original,
                final_decision=Decision.BLOCK,
                error_code="SECURITY_EVALUATION_FAILED",
            )

        fresh = fresh_decision.decision

        if fresh == Decision.BLOCK:
            return self._deny(
                request=request,
                original_decision=original,
                final_decision=Decision.BLOCK,
                error_code="FRESH_DECISION_BLOCKED",
            )

        # An old ALLOW cannot silently become an approval workflow.
        if original == Decision.ALLOW and fresh != Decision.ALLOW:
            return self._deny(
                request=request,
                original_decision=original,
                final_decision=fresh,
                error_code="FRESH_APPROVAL_REQUIRED",
            )

        reviewer_id: str | None = None

        # Consume only after fresh evaluation succeeds.
        if original == Decision.REVIEW:
            try:
                consumption = self.approval_manager.consume(
                    approval_token,
                    request,
                )
                reviewer_id = consumption.reviewer_id
            except Exception:
                return self._deny(
                    request=request,
                    original_decision=original,
                    final_decision=fresh,
                    error_code="APPROVAL_VALIDATION_FAILED",
                )

        # This event MUST persist before a handler can run.
        attempt_recorded = self._record(
            request=request,
            event_type="EXECUTION_ATTEMPT",
            original_decision=original,
            final_decision=fresh,
            reviewer_id=reviewer_id,
        )

        if not attempt_recorded:
            return ExecutionResult(
                request_id=request.request_id,
                executed=False,
                decision=Decision.BLOCK,
                error_code="AUDIT_FAILURE",
                audit_recorded=False,
            )

        # Give the handler an immutable copy, not the request's mutable dict.
        try:
            frozen_parameters = self._freeze(
                json.loads(encoded_parameters.decode("utf-8"))
            )
            handler_result = handler(frozen_parameters)
        except Exception:
            completed = self._record(
                request=request,
                event_type="EXECUTION_FAILED",
                original_decision=original,
                final_decision=fresh,
                reviewer_id=reviewer_id,
                error_code="HANDLER_ERROR",
            )

            return ExecutionResult(
                request_id=request.request_id,
                executed=True,
                decision=fresh,
                error_code="HANDLER_ERROR" if completed else "AUDIT_COMPLETION_FAILED",
                audit_recorded=completed,
            )

        # Validate and hash the result. Never persist its raw value.
        try:
            encoded_result = self._validate_json(
                handler_result,
                max_bytes=self.MAX_JSON_BYTES,
            )
            result_digest = hashlib.sha256(encoded_result).hexdigest()
        except ValueError:
            completed = self._record(
                request=request,
                event_type="EXECUTION_FAILED",
                original_decision=original,
                final_decision=fresh,
                reviewer_id=reviewer_id,
                error_code="INVALID_HANDLER_RESULT",
            )

            return ExecutionResult(
                request_id=request.request_id,
                executed=True,
                decision=fresh,
                error_code="INVALID_HANDLER_RESULT"
                if completed
                else "AUDIT_COMPLETION_FAILED",
                audit_recorded=completed,
            )

        completed = self._record(
            request=request,
            event_type="EXECUTION_SUCCEEDED",
            original_decision=original,
            final_decision=fresh,
            reviewer_id=reviewer_id,
            result_sha256=result_digest,
        )

        return ExecutionResult(
            request_id=request.request_id,
            executed=True,
            decision=fresh,
            result=json.loads(encoded_result.decode("utf-8")),
            error_code=None if completed else "AUDIT_COMPLETION_FAILED",
            audit_recorded=completed,
        )
