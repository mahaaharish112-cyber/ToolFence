"""Security tests for the restricted execution adapter."""

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from sqlalchemy import select

from toolfence.approval import ApprovalManager
from toolfence.audit import ExecutionAuditLogger
from toolfence.core.enums import Decision
from toolfence.core.models import ActionRequest, SecurityDecision
from toolfence.database import Database, ExecutionAuditEvent
from toolfence.execution import SafeExecutor, build_demo_handlers


class FakeReviewerAuthorizer:
    """Test-only reviewer authorization."""

    def is_authorized(self, reviewer_id: str) -> bool:
        return reviewer_id == "reviewer-1"


class FakeEvaluator:
    """Return configured decisions and track evaluation calls."""

    def __init__(self, *decisions):
        self.decisions = list(decisions)
        self.calls = 0

    def evaluate(self, request):
        self.calls += 1

        if not self.decisions:
            raise RuntimeError("No evaluation result configured.")

        decision = self.decisions.pop(0)

        if isinstance(decision, Exception):
            raise decision

        return decision


class FailingAuditLogger:
    """Audit logger that always fails."""

    def record(self, **kwargs):
        raise RuntimeError("Private database failure detail.")


class FailingCompletionAuditLogger:
    """Allow the attempt event but fail the completion event."""

    def __init__(self):
        self.calls = 0

    def record(self, **kwargs):
        self.calls += 1

        if self.calls == 2:
            raise RuntimeError("Private completion failure.")


@pytest.fixture
def database():
    instance = Database("sqlite:///:memory:")
    instance.initialize()
    yield instance
    instance.dispose()


@pytest.fixture
def manager(database):
    return ApprovalManager(
        database=database,
        reviewer_authorizer=FakeReviewerAuthorizer(),
    )


@pytest.fixture
def audit_logger(database):
    return ExecutionAuditLogger(database)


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


def make_decision(request, decision):
    """Build a decision bound to the supplied request."""

    return SecurityDecision(
        request_id=request.request_id,
        decision=decision,
        risk_score={
            Decision.ALLOW: 10,
            Decision.REVIEW: 50,
            Decision.BLOCK: 100,
        }[decision],
        requires_approval=decision == Decision.REVIEW,
        reasons=("Test decision.",),
    )


def make_executor(
    evaluator,
    manager,
    audit_logger,
    handlers=None,
):
    return SafeExecutor(
        evaluator=evaluator,
        approval_manager=manager,
        audit_logger=audit_logger,
        handlers=handlers if handlers is not None else build_demo_handlers(),
    )


def get_events(database):
    with database.session_scope() as session:
        return session.scalars(
            select(ExecutionAuditEvent).order_by(ExecutionAuditEvent.id)
        ).all()


def approve_request(manager, request):
    review = make_decision(request, Decision.REVIEW)
    receipt = manager.create(request, review)
    manager.approve(receipt.approval_token, "reviewer-1")
    return review, receipt.approval_token


def test_allow_executes_registered_handler_and_records_audit(
    database,
    manager,
    audit_logger,
    action_request,
):
    evaluator = FakeEvaluator(make_decision(action_request, Decision.ALLOW))
    executor = make_executor(evaluator, manager, audit_logger)

    result = executor.execute(
        action_request,
        make_decision(action_request, Decision.ALLOW),
    )

    assert result.executed is True
    assert result.decision == Decision.ALLOW
    assert result.result == {"sum": 30}
    assert result.error_code is None
    assert result.audit_recorded is True
    assert evaluator.calls == 1

    events = get_events(database)

    assert [event.event_type for event in events] == [
        "EXECUTION_ATTEMPT",
        "EXECUTION_SUCCEEDED",
    ]


def test_original_block_never_calls_evaluator_or_handler(
    database,
    manager,
    audit_logger,
    action_request,
):
    calls = []

    def handler(parameters):
        calls.append(parameters)
        return {"unexpected": True}

    evaluator = FakeEvaluator()
    executor = make_executor(
        evaluator,
        manager,
        audit_logger,
        {("demo", "add"): handler},
    )

    result = executor.execute(
        action_request,
        make_decision(action_request, Decision.BLOCK),
    )

    assert result.executed is False
    assert result.decision == Decision.BLOCK
    assert result.error_code == "ORIGINAL_DECISION_BLOCKED"
    assert evaluator.calls == 0
    assert calls == []


def test_allow_cannot_silently_become_review(
    database,
    manager,
    audit_logger,
    action_request,
):
    evaluator = FakeEvaluator(make_decision(action_request, Decision.REVIEW))
    executor = make_executor(evaluator, manager, audit_logger)

    result = executor.execute(
        action_request,
        make_decision(action_request, Decision.ALLOW),
    )

    assert result.executed is False
    assert result.error_code == "FRESH_APPROVAL_REQUIRED"


def test_fresh_block_prevents_execution(
    database,
    manager,
    audit_logger,
    action_request,
):
    evaluator = FakeEvaluator(make_decision(action_request, Decision.BLOCK))
    executor = make_executor(evaluator, manager, audit_logger)

    result = executor.execute(
        action_request,
        make_decision(action_request, Decision.ALLOW),
    )

    assert result.executed is False
    assert result.decision == Decision.BLOCK
    assert result.error_code == "FRESH_DECISION_BLOCKED"


def test_evaluator_failure_fails_closed(
    database,
    manager,
    audit_logger,
    action_request,
):
    evaluator = FakeEvaluator(RuntimeError("Private evaluator details"))
    executor = make_executor(evaluator, manager, audit_logger)

    result = executor.execute(
        action_request,
        make_decision(action_request, Decision.ALLOW),
    )

    assert result.executed is False
    assert result.decision == Decision.BLOCK
    assert result.error_code == "SECURITY_EVALUATION_FAILED"


def test_review_without_token_is_denied(
    database,
    manager,
    audit_logger,
    action_request,
):
    evaluator = FakeEvaluator()
    executor = make_executor(evaluator, manager, audit_logger)

    result = executor.execute(
        action_request,
        make_decision(action_request, Decision.REVIEW),
    )

    assert result.executed is False
    assert result.error_code == "APPROVAL_REQUIRED"
    assert evaluator.calls == 0


def test_approved_review_executes_once(
    database,
    manager,
    audit_logger,
    action_request,
):
    review, token = approve_request(manager, action_request)

    evaluator = FakeEvaluator(
        make_decision(action_request, Decision.ALLOW),
        make_decision(action_request, Decision.ALLOW),
    )
    executor = make_executor(evaluator, manager, audit_logger)

    result = executor.execute(action_request, review, token)

    assert result.executed is True
    assert result.result == {"sum": 30}
    assert result.audit_recorded is True

    second_result = executor.execute(action_request, review, token)

    assert second_result.executed is False
    assert second_result.error_code == "APPROVAL_VALIDATION_FAILED"


def test_unregistered_handler_is_denied(
    database,
    manager,
    audit_logger,
    action_request,
):
    evaluator = FakeEvaluator()
    executor = make_executor(
        evaluator,
        manager,
        audit_logger,
        {},
    )

    result = executor.execute(
        action_request,
        make_decision(action_request, Decision.ALLOW),
    )

    assert result.executed is False
    assert result.error_code == "HANDLER_NOT_REGISTERED"
    assert evaluator.calls == 0


def test_request_decision_binding_mismatch_is_denied(
    database,
    manager,
    audit_logger,
    action_request,
):
    evaluator = FakeEvaluator()
    executor = make_executor(evaluator, manager, audit_logger)

    wrong_decision = SecurityDecision(
        request_id=uuid4(),
        decision=Decision.ALLOW,
        risk_score=10,
        requires_approval=False,
    )

    result = executor.execute(action_request, wrong_decision)

    assert result.executed is False
    assert result.error_code == "DECISION_BINDING_MISMATCH"
    assert evaluator.calls == 0


def test_invalid_parameters_are_rejected_before_execution(
    database,
    manager,
    audit_logger,
    action_request,
):
    cyclic_parameters = {}
    cyclic_parameters["self"] = cyclic_parameters

    invalid_request = action_request.model_copy(
        update={"parameters": cyclic_parameters}
    )

    evaluator = FakeEvaluator()
    executor = make_executor(evaluator, manager, audit_logger)

    result = executor.execute(
        invalid_request,
        make_decision(invalid_request, Decision.ALLOW),
    )

    assert result.executed is False
    assert result.error_code == "INVALID_PARAMETERS"
    assert evaluator.calls == 0


def test_handler_exception_does_not_expose_exception_message(
    database,
    manager,
    audit_logger,
    action_request,
):
    def failing_handler(parameters):
        raise RuntimeError("SECRET_INTERNAL_DATABASE_PASSWORD")

    evaluator = FakeEvaluator(make_decision(action_request, Decision.ALLOW))
    executor = make_executor(
        evaluator,
        manager,
        audit_logger,
        {("demo", "add"): failing_handler},
    )

    result = executor.execute(
        action_request,
        make_decision(action_request, Decision.ALLOW),
    )

    assert result.executed is True
    assert result.error_code == "HANDLER_ERROR"
    assert "SECRET_INTERNAL_DATABASE_PASSWORD" not in str(result)

    events = get_events(database)

    assert events[-1].event_type == "EXECUTION_FAILED"
    assert events[-1].error_code == "HANDLER_ERROR"


def test_invalid_handler_result_is_not_returned(
    database,
    manager,
    audit_logger,
    action_request,
):
    def invalid_handler(parameters):
        return object()

    evaluator = FakeEvaluator(make_decision(action_request, Decision.ALLOW))
    executor = make_executor(
        evaluator,
        manager,
        audit_logger,
        {("demo", "add"): invalid_handler},
    )

    result = executor.execute(
        action_request,
        make_decision(action_request, Decision.ALLOW),
    )

    assert result.executed is True
    assert result.result is None
    assert result.error_code == "INVALID_HANDLER_RESULT"


def test_audit_attempt_failure_prevents_handler_execution(
    manager,
    action_request,
):
    calls = []

    def handler(parameters):
        calls.append(parameters)
        return {"sum": 30}

    evaluator = FakeEvaluator(make_decision(action_request, Decision.ALLOW))
    executor = make_executor(
        evaluator,
        manager,
        FailingAuditLogger(),
        {("demo", "add"): handler},
    )

    result = executor.execute(
        action_request,
        make_decision(action_request, Decision.ALLOW),
    )

    assert result.executed is False
    assert result.decision == Decision.BLOCK
    assert result.error_code == "AUDIT_FAILURE"
    assert calls == []


def test_completion_audit_failure_reports_execution_occurred(
    manager,
    action_request,
):
    calls = []

    def handler(parameters):
        calls.append(parameters)
        return {"sum": 30}

    evaluator = FakeEvaluator(make_decision(action_request, Decision.ALLOW))
    executor = make_executor(
        evaluator,
        manager,
        FailingCompletionAuditLogger(),
        {("demo", "add"): handler},
    )

    result = executor.execute(
        action_request,
        make_decision(action_request, Decision.ALLOW),
    )

    assert result.executed is True
    assert result.result == {"sum": 30}
    assert result.error_code == "AUDIT_COMPLETION_FAILED"
    assert result.audit_recorded is False
    assert len(calls) == 1


def test_handler_receives_immutable_parameter_copy(
    manager,
    audit_logger,
    action_request,
):
    request = action_request.model_copy(
        update={
            "parameters": {
                "nested": {"items": [1, 2, 3]},
            }
        }
    )

    received = {}

    def handler(parameters):
        received["parameters"] = parameters

        assert parameters["nested"]["items"] == (1, 2, 3)

        with pytest.raises(TypeError):
            parameters["new"] = "value"

        return {"safe": True}

    evaluator = FakeEvaluator(make_decision(request, Decision.ALLOW))
    executor = make_executor(
        evaluator,
        manager,
        audit_logger,
        {("demo", "add"): handler},
    )

    result = executor.execute(
        request,
        make_decision(request, Decision.ALLOW),
    )

    assert result.executed is True
    assert result.result == {"safe": True}
    assert "new" not in request.parameters


def test_evaluator_cannot_mutate_execution_parameter_snapshot(
    manager,
    audit_logger,
    action_request,
):
    class MutatingEvaluator:
        def evaluate(self, request):
            request.parameters["left"] = 999
            return make_decision(request, Decision.ALLOW)

    received = {}

    def handler(parameters):
        received.update(parameters)
        return {"sum": parameters["left"] + parameters["right"]}

    executor = make_executor(
        MutatingEvaluator(),
        manager,
        audit_logger,
        {("demo", "add"): handler},
    )

    result = executor.execute(
        action_request,
        make_decision(action_request, Decision.ALLOW),
    )

    assert result.executed is True
    assert result.result == {"sum": 30}
    assert received == {"left": 10, "right": 20}
    assert action_request.parameters == {"left": 10, "right": 20}
