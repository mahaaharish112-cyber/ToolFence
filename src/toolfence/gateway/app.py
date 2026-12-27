"""FastAPI application factory for ToolFence."""

from __future__ import annotations

from collections.abc import Mapping

from fastapi import FastAPI

from toolfence.core.config import AppConfig, settings
from toolfence.core.evaluator import SecurityEvaluator
from toolfence.gateway.auth import AgentAuthenticator
from toolfence.gateway.middleware import RequestSizeLimitMiddleware
from toolfence.gateway.routes import create_router


def create_app(
    evaluator: SecurityEvaluator,
    credentials: Mapping[str, str],
    config: AppConfig | None = None,
) -> FastAPI:
    """Create a configured ToolFence gateway application.

    Args:
        evaluator: Configured security evaluator.
        credentials: Administrator-configured API-key-to-agent mapping.
        config: Application configuration.

    Returns:
        Configured FastAPI application.
    """

    app_config = config or settings

    authenticator = AgentAuthenticator(credentials)

    app = FastAPI(
        title=f"{app_config.app_name} Gateway",
        description=("Security gateway for evaluating AI-agent tool actions."),
        version="1.0.0",
        debug=app_config.debug,
    )

    app.add_middleware(
        RequestSizeLimitMiddleware,
        max_request_size_bytes=app_config.max_request_size_bytes,
    )

    app.include_router(
        create_router(
            evaluator=evaluator,
            authenticator=authenticator,
        )
    )

    @app.get(
        "/health",
        tags=["System"],
        summary="Gateway health check",
    )
    async def health_check() -> dict[str, str]:
        return {
            "status": "healthy",
            "service": app_config.app_name,
        }

    @app.get(
        "/api/v1/info",
        tags=["System"],
        summary="Gateway information",
    )
    async def gateway_info() -> dict[str, str]:
        return {
            "name": app_config.app_name,
            "environment": app_config.environment.value,
            "policy_version": app_config.policy_version,
        }

    return app
