import pytest

from ledgerguard.mcp_tools import MCPSandboxError, ReadOnlyMCPSandbox


def test_allows_read_only_tools_and_tracks_budgets():
    sandbox = ReadOnlyMCPSandbox(role="fsm_reader", max_steps=2, max_tokens=500)
    age, steps, tokens = sandbox.invoke("get_account_age", "usr-new-bot", 0, 0)
    assert age["account_age_days"] == 2
    assert steps == 1 and tokens == 120

    risk, steps, tokens = sandbox.invoke("get_graph_risk", "usr-new-bot", steps, tokens)
    assert risk["cluster_risk"] >= 0.9
    assert steps == 2 and tokens == 300


def test_blocks_write_tool_and_rbac_violation():
    sandbox = ReadOnlyMCPSandbox(role="fsm_reader", max_steps=4, max_tokens=1000)
    with pytest.raises(MCPSandboxError, match="write tools are forbidden"):
        sandbox.invoke("delete_account", "usr-1", 0, 0)

    bad_role = ReadOnlyMCPSandbox(role="guest", max_steps=4, max_tokens=1000)
    with pytest.raises(MCPSandboxError, match="RBAC denied"):
        bad_role.invoke("get_account_age", "usr-1", 0, 0)


def test_enforces_step_and_token_budgets():
    tight_steps = ReadOnlyMCPSandbox(role="fsm_reader", max_steps=1, max_tokens=1000)
    with pytest.raises(MCPSandboxError, match="Step budget"):
        tight_steps.invoke("get_graph_risk", "usr-1", steps_used=1, tokens_used=100)

    tight_tokens = ReadOnlyMCPSandbox(role="fsm_reader", max_steps=4, max_tokens=150)
    with pytest.raises(MCPSandboxError, match="Token budget"):
        tight_tokens.invoke("get_graph_risk", "usr-1", steps_used=0, tokens_used=0)
