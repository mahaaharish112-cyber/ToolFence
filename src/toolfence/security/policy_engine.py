"""Deterministic authorization policy engine."""

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType


@dataclass(frozen=True, slots=True)
class PolicyResult:
    """Result of evaluating an action against security policies."""

    allowed: bool
    reason: str


@dataclass(frozen=True, slots=True)
class _AgentPolicySnapshot:
    """Immutable snapshot of an agent's administrator-defined permissions."""

    agent_id: str
    tool_permissions: Mapping[str, frozenset[str]]
    allowed_paths: tuple[Path, ...]


class PolicyEngine:
    """Evaluate agent permissions before any requested action executes.

    Permissions are copied into immutable snapshots during initialization.
    Later changes to the original permission objects cannot grant access.

    The engine never executes commands or performs filesystem operations.
    """

    FORBIDDEN_COMMAND_TOOLS = frozenset(
        {
            "shell",
            "terminal",
            "command",
            "bash",
            "powershell",
            "cmd",
            "subprocess",
            "os.system",
        }
    )

    def __init__(
        self,
        *,
        policies: Mapping,
        workspace_root: Path,
        protected_paths: tuple[Path, ...] = (),
    ) -> None:
        """Initialize the engine with trusted administrator policies."""

        self._workspace_root = workspace_root.resolve()

        if not self._workspace_root.is_dir():
            raise ValueError("Workspace root must be an existing directory.")

        snapshots: dict[str, _AgentPolicySnapshot] = {}

        for agent_id, permissions in policies.items():
            if agent_id != permissions.agent_id:
                raise ValueError("Policy mapping key must match permissions.agent_id.")

            if agent_id in snapshots:
                raise ValueError(f"Duplicate policy for agent '{agent_id}'.")

            # Copy the nested mapping before wrapping it in a read-only view.
            tool_permissions = MappingProxyType(
                {
                    tool_name: frozenset(actions)
                    for tool_name, actions in permissions.tool_permissions.items()
                }
            )

            snapshots[agent_id] = _AgentPolicySnapshot(
                agent_id=agent_id,
                tool_permissions=tool_permissions,
                allowed_paths=tuple(permissions.allowed_paths),
            )

        # Prevent changes to the engine's top-level policy mapping.
        self._policies: Mapping[str, _AgentPolicySnapshot] = MappingProxyType(snapshots)

        self._protected_paths = tuple(path.resolve() for path in protected_paths)

    def evaluate(self, request) -> PolicyResult:
        """Evaluate whether an agent may perform a requested action."""

        permissions = self._policies.get(request.agent_id)

        if permissions is None:
            return PolicyResult(
                allowed=False,
                reason="Unknown or unauthorized agent.",
            )

        tool_name = request.tool_name
        action = request.action

        if tool_name.lower() in self.FORBIDDEN_COMMAND_TOOLS:
            return PolicyResult(
                allowed=False,
                reason="Arbitrary command execution is forbidden.",
            )

        allowed_actions = permissions.tool_permissions.get(tool_name)

        if allowed_actions is None:
            return PolicyResult(
                allowed=False,
                reason=f"Tool '{tool_name}' is not authorized.",
            )

        if action not in allowed_actions:
            return PolicyResult(
                allowed=False,
                reason=(f"Action '{action}' is not authorized for tool '{tool_name}'."),
            )

        if self._is_filesystem_tool(tool_name):
            return self._evaluate_filesystem_access(
                request=request,
                permissions=permissions,
            )

        return PolicyResult(
            allowed=True,
            reason="Agent, tool and action are authorized.",
        )

    @staticmethod
    def _is_filesystem_tool(tool_name: str) -> bool:
        """Identify tools that access filesystem resources."""

        return tool_name.lower() in {
            "filesystem",
            "file",
            "file_system",
        }

    def _evaluate_filesystem_access(
        self,
        *,
        request,
        permissions: _AgentPolicySnapshot,
    ) -> PolicyResult:
        """Check filesystem access against workspace restrictions."""

        requested_path = request.parameters.get("path")

        if not isinstance(requested_path, (str, Path)):
            return PolicyResult(
                allowed=False,
                reason="Filesystem requests require a valid path.",
            )

        if not str(requested_path).strip():
            return PolicyResult(
                allowed=False,
                reason="Filesystem path cannot be empty.",
            )

        raw_path = Path(requested_path)

        if ".." in raw_path.parts:
            return PolicyResult(
                allowed=False,
                reason="Path traversal is not permitted.",
            )

        if raw_path.is_absolute():
            candidate = raw_path
        else:
            candidate = self._workspace_root / raw_path

        try:
            resolved_path = candidate.resolve(strict=False)
        except (OSError, RuntimeError, ValueError):
            return PolicyResult(
                allowed=False,
                reason="Filesystem path could not be resolved safely.",
            )

        if not self._is_within(
            resolved_path,
            self._workspace_root,
        ):
            return PolicyResult(
                allowed=False,
                reason="Filesystem path escapes the permitted workspace.",
            )

        for protected_path in self._protected_paths:
            if self._is_within(resolved_path, protected_path):
                return PolicyResult(
                    allowed=False,
                    reason="Access to a protected path is forbidden.",
                )

        if not permissions.allowed_paths:
            return PolicyResult(
                allowed=False,
                reason="Agent has no filesystem path permissions.",
            )

        permitted = False

        for allowed_path in permissions.allowed_paths:
            try:
                resolved_allowed_path = (
                    allowed_path
                    if allowed_path.is_absolute()
                    else self._workspace_root / allowed_path
                ).resolve(strict=False)
            except (OSError, RuntimeError, ValueError):
                continue

            if not self._is_within(
                resolved_allowed_path,
                self._workspace_root,
            ):
                continue

            if self._is_within(
                resolved_path,
                resolved_allowed_path,
            ):
                permitted = True
                break

        if not permitted:
            return PolicyResult(
                allowed=False,
                reason="Filesystem path is outside the agent's permissions.",
            )

        return PolicyResult(
            allowed=True,
            reason="Filesystem access is authorized.",
        )

    @staticmethod
    def _is_within(
        path: Path,
        parent: Path,
    ) -> bool:
        """Return whether path is parent or a descendant of parent."""

        try:
            path.relative_to(parent)
            return True
        except ValueError:
            return False
