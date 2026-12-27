"""Application runtime and shared dependency composition for ToolFence."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from fastapi import FastAPI

from toolfence.approval import ApprovalManager, ReviewerAuthorizer
from toolfence.audit import ExecutionAuditLogger
from toolfence.core.config import AppConfig, settings
from toolfence.core.evaluator import SecurityEvaluator
from toolfence.database.connection import Database
from toolfence.execution import SafeExecutor, build_demo_handlers
from toolfence.execution.adapter import ToolHandler
from toolfence.gateway.app import create_app
from toolfence.security.permissions import AgentPermissions
from toolfence.security.policy_engine import PolicyEngine


@dataclass(slots=True)
class ToolFenceRuntime:
    """Own and coordinate the lifetime of ToolFence dependencies."""

    config: AppConfig
    database: Database
    policy_engine: PolicyEngine
    evaluator: SecurityEvaluator
    approval_manager: ApprovalManager
    audit_logger: ExecutionAuditLogger
    executor: SafeExecutor
    app: FastAPI

    _closed: bool = False

    @classmethod
    def create(
        cls,
        *,
        credentials: Mapping[str, str],
        policies: Mapping[str, AgentPermissions],
        workspace_root: Path,
        reviewer_authorizer: ReviewerAuthorizer,
        config: AppConfig | None = None,
        protected_paths: tuple[Path, ...] = (),
        handlers: Mapping[tuple[str, str], ToolHandler] | None = None,
    ) -> ToolFenceRuntime:
        """Construct a runtime with shared persistent dependencies."""

        app_config = config or settings

        if not credentials:
            raise ValueError("Agent credentials are required.")

        if reviewer_authorizer is None:
            raise ValueError("A trusted reviewer authorizer is required.")

        if not isinstance(workspace_root, Path):
            raise TypeError("workspace_root must be a pathlib.Path.")

        workspace = workspace_root.resolve()

        if not workspace.is_dir():
            raise ValueError("Workspace root must be an existing directory.")

        for agent_id in credentials.values():
            if not isinstance(agent_id, str) or agent_id not in policies:
                raise ValueError(
                    "Every authenticated agent must have an explicit policy."
                )

        if not policies:
            raise ValueError("At least one agent permission policy is required.")

        database = Database(app_config.database_url)

        try:
            database.initialize()

            policy_engine = PolicyEngine(
                policies=policies,
                workspace_root=workspace,
                protected_paths=protected_paths,
            )

            evaluator = SecurityEvaluator(
                policy_engine=policy_engine,
                config=app_config,
            )

            approval_manager = ApprovalManager(
                database=database,
                reviewer_authorizer=reviewer_authorizer,
            )

            audit_logger = ExecutionAuditLogger(database)

            executor = SafeExecutor(
                evaluator=evaluator,
                approval_manager=approval_manager,
                audit_logger=audit_logger,
                handlers=(build_demo_handlers() if handlers is None else handlers),
            )

            app = create_app(
                evaluator=evaluator,
                credentials=credentials,
                config=app_config,
            )

            return cls(
                config=app_config,
                database=database,
                policy_engine=policy_engine,
                evaluator=evaluator,
                approval_manager=approval_manager,
                audit_logger=audit_logger,
                executor=executor,
                app=app,
            )

        except Exception:
            database.dispose()
            raise

    def close(self) -> None:
        """Release database resources exactly once."""

        if self._closed:
            return

        self.database.dispose()
        self._closed = True

    def __enter__(self) -> ToolFenceRuntime:
        if self._closed:
            raise RuntimeError("ToolFence runtime is already closed.")

        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()
