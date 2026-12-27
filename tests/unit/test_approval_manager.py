"""Security tests for the ToolFence approval manager."""

import hashlib
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import select

from toolfence.approval import (
    ApprovalBindingError,
    ApprovalExpiredError,
    ApprovalManager,
    ApprovalStateError,
    ApprovalValidationError,
    ReviewerAuthorizationError,
)
from toolfence.core.enums import Decision
from toolfence.core.models import ActionRequest, SecurityDecision
from toolfence.database import ApprovalEvent, ApprovalRecord, Database


class FakeReviewerAuthorizer:
    """Test-only reviewer authorization implementation."""

    def __init__(self, allowed_reviewers: set[str]) -> None:
        self.allowed_reviewers = allowed_reviewers

    def is_authorized(self, reviewer_id: str) -> bool:
        return reviewer_id in self.allowed_reviewers


@pytest.fixture
def database():
    """Create an isolated in-memory database."""

    instance = Database("sqlite:///:memory:")
    instance.initialize()

    yield instance

    instance.dispose()


@pytest.fixture
def manager(database):
    """Create an approval manager with a test reviewer."""

    return ApprovalManager(
        database=database,
        reviewer_authorizer=FakeReviewerAuthorizer({"reviewer-1"}),
        default_ttl=timedelta(minutes=5),
        maximum_ttl=timedelta(minutes=30),
    )


@pytest.fixture
def action_request():
    """Create a representative action action_request."""

    return ActionRequest(
        agent_id="agent-1",
        tool_name="filesystem",
        action="read",
        parameters={
            "path": "workspace/report.txt",
            "encoding": "utf-8",
        },
    )


@pytest.fixture
def review_decision(action_request):
    """Create a matching REVIEW decision."""

    return SecurityDecision(
        request_id=action_request.request_id,
        decision=Decision.REVIEW,
        risk_score=50,
        requires_approval=True,
        reasons=("Human approval required.",),
    )


def get_record(database, token):
    """Retrieve a record using the token digest."""

    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()

    with database.session_scope() as session:
        return session.get(ApprovalRecord, token_hash)


def get_events(database, token):
    """Retrieve audit events using the token digest."""

    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()

    with database.session_scope() as session:
        return session.scalars(
            select(ApprovalEvent)
            .where(ApprovalEvent.approval_id == token_hash)
            .order_by(ApprovalEvent.id)
        ).all()


def create_pending(manager, action_request, review_decision):
    """Create a pending approval."""

    return manager.create(action_request, review_decision)


def test_only_review_decisions_can_create_approvals(
    manager,
    action_request,
):
    """ALLOW and BLOCK decisions cannot create approvals."""

    for decision in (Decision.ALLOW, Decision.BLOCK):
        security_decision = SecurityDecision(
            request_id=action_request.request_id,
            decision=decision,
            risk_score=10 if decision == Decision.ALLOW else 100,
            requires_approval=False,
        )

        with pytest.raises(ApprovalStateError):
            manager.create(action_request, security_decision)


def test_create_approval_persists_pending_record(
    manager,
    database,
    action_request,
    review_decision,
):
    """Creation persists a pending approval and audit event."""

    receipt = create_pending(manager, action_request, review_decision)

    record = get_record(database, receipt.approval_token)

    assert record is not None
    assert record.status == "PENDING"
    assert record.request_id == str(action_request.request_id)
    assert record.agent_id == action_request.agent_id
    assert record.tool_name == action_request.tool_name
    assert record.action == action_request.action


def test_raw_approval_token_is_not_stored(
    manager,
    database,
    action_request,
    review_decision,
):
    """The database stores only the SHA-256 token digest."""

    receipt = create_pending(manager, action_request, review_decision)

    record = get_record(database, receipt.approval_token)

    assert record is not None
    assert record.approval_id != receipt.approval_token
    assert len(record.approval_id) == 64


def test_creation_records_only_parameter_hash(
    manager,
    database,
    action_request,
    review_decision,
):
    """Raw parameter values are not persisted in approval records."""

    receipt = create_pending(manager, action_request, review_decision)

    record = get_record(database, receipt.approval_token)

    assert record is not None
    assert len(record.parameters_sha256) == 64
    assert "workspace/report.txt" not in str(record.parameters_sha256)


def test_mismatched_decision_request_is_rejected(
    manager,
    action_request,
):
    """A decision cannot authorize another action_request identifier."""

    decision = SecurityDecision(
        request_id=uuid4(),
        decision=Decision.REVIEW,
        risk_score=50,
        requires_approval=True,
    )

    with pytest.raises(ApprovalBindingError):
        manager.create(action_request, decision)


def test_reviewer_can_approve_pending_request(
    manager,
    database,
    action_request,
    review_decision,
):
    """An authorized reviewer can approve a pending action_request."""

    receipt = create_pending(manager, action_request, review_decision)

    manager.approve(receipt.approval_token, "reviewer-1")

    record = get_record(database, receipt.approval_token)

    assert record is not None
    assert record.status == "APPROVED"
    assert record.reviewed_by == "reviewer-1"


def test_unauthorized_reviewer_cannot_approve(
    manager,
    database,
    action_request,
    review_decision,
):
    """An unauthorized reviewer cannot change approval state."""

    receipt = create_pending(manager, action_request, review_decision)

    with pytest.raises(ReviewerAuthorizationError):
        manager.approve(receipt.approval_token, "attacker")

    record = get_record(database, receipt.approval_token)

    assert record is not None
    assert record.status == "PENDING"


def test_approval_cannot_be_approved_twice(
    manager,
    action_request,
    review_decision,
):
    """A second approval transition is rejected."""

    receipt = create_pending(manager, action_request, review_decision)

    manager.approve(receipt.approval_token, "reviewer-1")

    with pytest.raises(ApprovalStateError):
        manager.approve(receipt.approval_token, "reviewer-1")


def test_reviewer_can_reject_pending_request(
    manager,
    database,
    action_request,
    review_decision,
):
    """An authorized reviewer can reject a pending action_request."""

    receipt = create_pending(manager, action_request, review_decision)

    manager.reject(receipt.approval_token, "reviewer-1")

    record = get_record(database, receipt.approval_token)

    assert record is not None
    assert record.status == "REJECTED"


def test_rejected_approval_cannot_be_consumed(
    manager,
    action_request,
    review_decision,
):
    """Rejected approvals cannot authorize an action."""

    receipt = create_pending(manager, action_request, review_decision)

    manager.reject(receipt.approval_token, "reviewer-1")

    with pytest.raises(ApprovalStateError):
        manager.consume(receipt.approval_token, action_request)


def test_exact_action_can_be_consumed_once(
    manager,
    database,
    action_request,
    review_decision,
):
    """An approved action can be consumed exactly once."""

    receipt = create_pending(manager, action_request, review_decision)

    manager.approve(receipt.approval_token, "reviewer-1")

    consumption = manager.consume(receipt.approval_token, action_request)

    assert consumption.request_id == action_request.request_id
    assert consumption.agent_id == action_request.agent_id
    assert consumption.tool_name == action_request.tool_name
    assert consumption.action == action_request.action
    assert consumption.reviewer_id == "reviewer-1"

    record = get_record(database, receipt.approval_token)

    assert record is not None
    assert record.status == "CONSUMED"

    with pytest.raises(ApprovalStateError):
        manager.consume(receipt.approval_token, action_request)


def test_changed_parameters_cannot_use_existing_approval(
    manager,
    action_request,
    review_decision,
):
    """Changing even one parameter invalidates approval binding."""

    receipt = create_pending(manager, action_request, review_decision)

    manager.approve(receipt.approval_token, "reviewer-1")

    changed_request = action_request.model_copy(
        update={
            "parameters": {
                "path": "workspace/other.txt",
                "encoding": "utf-8",
            }
        }
    )

    with pytest.raises(ApprovalBindingError):
        manager.consume(receipt.approval_token, changed_request)


def test_changed_action_cannot_use_existing_approval(
    manager,
    action_request,
    review_decision,
):
    """An approval cannot authorize a different action."""

    receipt = create_pending(manager, action_request, review_decision)

    manager.approve(receipt.approval_token, "reviewer-1")

    changed_request = action_request.model_copy(update={"action": "delete"})

    with pytest.raises(ApprovalBindingError):
        manager.consume(receipt.approval_token, changed_request)


def test_changed_agent_cannot_use_existing_approval(
    manager,
    action_request,
    review_decision,
):
    """An approval cannot be transferred to another agent."""

    receipt = create_pending(manager, action_request, review_decision)

    manager.approve(receipt.approval_token, "reviewer-1")

    changed_request = action_request.model_copy(update={"agent_id": "agent-2"})

    with pytest.raises(ApprovalBindingError):
        manager.consume(receipt.approval_token, changed_request)


def test_expired_approval_cannot_be_approved(
    manager,
    database,
    action_request,
    review_decision,
):
    """Expired pending approvals cannot be approved."""

    receipt = manager.create(
        action_request,
        review_decision,
        ttl=timedelta(seconds=1),
    )

    token_hash = (
        __import__("hashlib").sha256(receipt.approval_token.encode("utf-8")).hexdigest()
    )

    with database.session_scope() as session:
        record = session.get(ApprovalRecord, token_hash)
        assert record is not None
        expired_at = datetime.now(UTC) - timedelta(seconds=1)
        record.created_at = expired_at - timedelta(days=1)
        record.expires_at = expired_at

    with pytest.raises(ApprovalExpiredError):
        manager.approve(receipt.approval_token, "reviewer-1")

    record = get_record(database, receipt.approval_token)

    assert record is not None
    assert record.status == "EXPIRED"


def test_audit_events_record_lifecycle(
    manager,
    database,
    action_request,
    review_decision,
):
    """Creation, approval and consumption generate audit events."""

    receipt = create_pending(manager, action_request, review_decision)

    manager.approve(receipt.approval_token, "reviewer-1")
    manager.consume(receipt.approval_token, action_request)

    events = get_events(database, receipt.approval_token)

    assert [item.event_type for item in events] == [
        "CREATED",
        "APPROVED",
        "CONSUMED",
    ]


def test_parameter_hash_is_order_independent(
    manager,
    action_request,
    review_decision,
):
    """Equivalent JSON objects with different key order have equal hashes."""

    receipt = create_pending(manager, action_request, review_decision)

    manager.approve(receipt.approval_token, "reviewer-1")

    reordered_request = action_request.model_copy(
        update={
            "parameters": {
                "encoding": "utf-8",
                "path": "workspace/report.txt",
            }
        }
    )

    consumption = manager.consume(receipt.approval_token, reordered_request)

    assert consumption.request_id == action_request.request_id


def test_non_finite_parameter_values_are_rejected(
    manager,
    action_request,
    review_decision,
):
    """NaN and infinity are not valid canonical JSON values."""

    invalid_request = action_request.model_copy(
        update={"parameters": {"value": float("nan")}}
    )

    with pytest.raises(ApprovalValidationError):
        manager.create(invalid_request, review_decision)
