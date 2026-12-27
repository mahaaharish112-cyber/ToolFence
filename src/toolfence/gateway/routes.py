"""HTTP routes for the ToolFence security gateway."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import ValidationError

from toolfence.core.evaluator import SecurityEvaluator
from toolfence.core.models import ActionRequest, SecurityDecision
from toolfence.gateway.auth import AgentAuthenticator
from toolfence.gateway.schemas import GatewayDecision, GatewayRequest


def create_router(
    evaluator: SecurityEvaluator,
    authenticator: AgentAuthenticator,
) -> APIRouter:
    """Create routes with injected security dependencies."""

    router = APIRouter(prefix="/api/v1")

    async def authenticate_agent(
        api_key: str | None = Header(
            default=None,
            alias="X-ToolFence-API-Key",
        ),
    ) -> str:
        """Resolve the authenticated agent identity."""

        agent_id = authenticator.authenticate(api_key)

        if agent_id is None:
            raise HTTPException(
                status_code=401,
                detail="Invalid or missing API credentials.",
                headers={"WWW-Authenticate": "ApiKey"},
            )

        return agent_id

    @router.post(
        "/evaluate",
        response_model=GatewayDecision,
        summary="Evaluate an agent action",
        description=(
            "Authenticates an agent and evaluates its requested action. "
            "This endpoint never executes the requested tool."
        ),
    )
    def evaluate_action(
        payload: GatewayRequest,
        agent_id: str = Depends(authenticate_agent),
    ) -> GatewayDecision:
        """Evaluate an action using its authenticated agent identity."""

        try:
            action_request = ActionRequest(
                agent_id=agent_id,
                tool_name=payload.tool_name,
                action=payload.action,
                parameters=payload.parameters,
            )

            result = evaluator.evaluate(action_request)

            if not isinstance(result, SecurityDecision):
                raise TypeError("Evaluator returned an invalid decision.")

            return GatewayDecision.model_validate(result.model_dump())

        except (ValidationError, TypeError, ValueError):
            raise HTTPException(
                status_code=503,
                detail="Security evaluation failed. Action not authorized.",
            ) from None

        except Exception:
            raise HTTPException(
                status_code=503,
                detail=("Security evaluation unavailable. Action not authorized."),
            ) from None

    return router
