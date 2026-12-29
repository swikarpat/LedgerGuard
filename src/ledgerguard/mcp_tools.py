from __future__ import annotations

from dataclasses import dataclass
from typing import Callable


class MCPSandboxError(PermissionError):
    """Raised on RBAC violation or step/token budget exhaustion."""


@dataclass(frozen=True)
class MCPToolSpec:
    name: str
    read_only: bool
    allowed_roles: frozenset[str]
    token_cost: int
    handler: Callable[[str], dict]


def _default_account_age_stub(author_id: str) -> dict:
    # Deterministic stub based on author_id for reproducible tests and evals
    if "new" in author_id or "bot" in author_id:
        return {"author_id": author_id, "account_age_days": 2, "verified": False}
    if "creator" in author_id:
        return {"author_id": author_id, "account_age_days": 730, "verified": True}
    return {"author_id": author_id, "account_age_days": 180, "verified": False}


def _default_graph_risk_stub(author_id: str) -> dict:
    if "bot" in author_id or "scam" in author_id:
        return {"author_id": author_id, "cluster_risk": 0.92, "linked_flagged_accounts": 14}
    if "creator" in author_id:
        return {"author_id": author_id, "cluster_risk": 0.10, "linked_flagged_accounts": 0}
    return {"author_id": author_id, "cluster_risk": 0.35, "linked_flagged_accounts": 1}


class ReadOnlyMCPSandbox:
    """Read-only, RBAC-checked MCP-style tool runner enforcing step & token budgets."""

    def __init__(self, role: str = "fsm_reader", max_steps: int = 4, max_tokens: int = 1000) -> None:
        self._role = role
        self._max_steps = max_steps
        self._max_tokens = max_tokens
        self._tools: dict[str, MCPToolSpec] = {
            "get_account_age": MCPToolSpec(
                name="get_account_age",
                read_only=True,
                allowed_roles=frozenset({"fsm_reader"}),
                token_cost=120,
                handler=_default_account_age_stub,
            ),
            "get_graph_risk": MCPToolSpec(
                name="get_graph_risk",
                read_only=True,
                allowed_roles=frozenset({"fsm_reader"}),
                token_cost=180,
                handler=_default_graph_risk_stub,
            ),
            # Registered solely to verify RBAC / read-only enforcement rejects write attempts
            "delete_account": MCPToolSpec(
                name="delete_account",
                read_only=False,
                allowed_roles=frozenset({"admin_never_granted_to_fsm"}),
                token_cost=50,
                handler=lambda aid: {"deleted": aid},
            ),
        }

    def invoke(self, tool_name: str, author_id: str, steps_used: int, tokens_used: int) -> tuple[dict, int, int]:
        spec = self._tools.get(tool_name)
        if spec is None:
            raise MCPSandboxError(f"Unknown MCP tool: {tool_name}")
        if not spec.read_only:
            raise MCPSandboxError(f"Tool '{tool_name}' blocked: write tools are forbidden inside MCP sandbox.")
        if self._role not in spec.allowed_roles:
            raise MCPSandboxError(f"RBAC denied role '{self._role}' for tool '{tool_name}'.")
        if steps_used + 1 > self._max_steps:
            raise MCPSandboxError(f"Step budget exceeded ({steps_used + 1} > {self._max_steps}).")
        if tokens_used + spec.token_cost > self._max_tokens:
            raise MCPSandboxError(
                f"Token budget exceeded ({tokens_used + spec.token_cost} > {self._max_tokens})."
            )
        result = spec.handler(author_id)
        return result, steps_used + 1, tokens_used + spec.token_cost
