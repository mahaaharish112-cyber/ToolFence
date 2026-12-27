"""Run a harmless end-to-end ToolFence execution for the dashboard."""

from pathlib import Path
from secrets import token_urlsafe

from toolfence.core.config import AppConfig
from toolfence.core.enums import Decision
from toolfence.core.models import ActionRequest
from toolfence.runtime import ToolFenceRuntime
from toolfence.security.permissions import AgentPermissions


class DenyAllReviewers:
    """Fail-closed reviewer authorization for this ALLOW-only demo."""

    def is_authorized(self, reviewer_id: str) -> bool:
        return False


def main() -> None:
    config = AppConfig.from_env()
    workspace = Path.cwd().resolve()

    permissions = AgentPermissions(
        agent_id="dashboard-demo-agent",
        tool_permissions={
            "demo": frozenset({"add", "status"}),
        },
    )

    runtime = ToolFenceRuntime.create(
        credentials={
            token_urlsafe(48): "dashboard-demo-agent",
        },
        policies={
            "dashboard-demo-agent": permissions,
        },
        workspace_root=workspace,
        reviewer_authorizer=DenyAllReviewers(),
        config=config,
    )

    try:
        request = ActionRequest(
            agent_id="dashboard-demo-agent",
            tool_name="demo",
            action="add",
            parameters={
                "left": 21,
                "right": 21,
            },
        )

        decision = runtime.evaluator.evaluate(request)

        print("\n===== TOOLFENCE EVALUATION =====")
        print("Request ID:", request.request_id)
        print("Decision:", decision.decision.value)
        print("Risk score:", decision.risk_score)

        if decision.decision != Decision.ALLOW:
            print(
                "Execution skipped: request was not approved for automatic execution."
            )
            return

        result = runtime.executor.execute(
            request=request,
            original_decision=decision,
        )

        print("\n===== TOOLFENCE EXECUTION =====")
        print("Executed:", result.executed)
        print("Final decision:", result.decision.value)
        print("Result:", result.result)
        print("Audit recorded:", result.audit_recorded)

        if not result.executed or not result.audit_recorded:
            raise RuntimeError("Demo execution did not complete with a recorded audit.")

        print("\nSUCCESS: Real ToolFence execution and audit completed.")

    finally:
        runtime.close()


if __name__ == "__main__":
    main()
