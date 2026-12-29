from __future__ import annotations

import uuid
from typing import Callable

from ledgerguard.audit_sink import ImmutableAuditSink
from ledgerguard.config import Settings
from ledgerguard.mcp_tools import MCPSandboxError, ReadOnlyMCPSandbox
from ledgerguard.schemas import (
    HIGH_BLAST_RADIUS_ACTIONS,
    CaseRecord,
    HITLDecisionRequest,
    ProposedEnforcementAction,
    RiskScoredEvent,
)
from ledgerguard.wal_store import SQLiteWALStore


def decide_enforcement_action(event: RiskScoredEvent, context: dict) -> ProposedEnforcementAction:
    """Deterministic policy engine evaluating risk score + read-only MCP context."""
    age_days = int(context.get("account_age_days", 180))
    cluster_risk = float(context.get("cluster_risk", 0.0))

    if event.recommended_action == "LOG_ONLY":
        return "LOG_ONLY"

    if "monetization_abuse" in event.categories and event.risk_score >= 0.80:
        return "DEMONETIZE"

    if event.risk_score >= 0.85 and (age_days <= 7 or cluster_risk >= 0.80):
        return "BAN_ACCOUNT"

    if event.risk_score >= 0.65 or cluster_risk >= 0.65:
        return "LIMIT_REACH"

    return "WARN_USER"


class LedgerGuardFSM:
    """Deterministic FSM with SQLite/WAL checkpointing and HITL gating."""

    def __init__(
        self,
        settings: Settings,
        store: SQLiteWALStore | None = None,
        audit_sink: ImmutableAuditSink | None = None,
        mcp: ReadOnlyMCPSandbox | None = None,
        executor: Callable[[str, str], str] | None = None,
    ) -> None:
        self.settings = settings
        self.store = store or SQLiteWALStore(settings.wal_db_path)
        self.audit = audit_sink or ImmutableAuditSink(settings.audit_jsonl_path, topic=settings.topic_audit)
        self.mcp = mcp or ReadOnlyMCPSandbox(
            role="fsm_reader",
            max_steps=settings.max_steps,
            max_tokens=settings.max_tokens,
        )
        # Tracks actual side-effect executions so tests can assert zero double-bans
        self._executor = executor or (lambda case_id, action: f"rcpt-{case_id}-{action.lower()}")
        self.execution_calls: list[tuple[str, str]] = []

    def _execute_once(self, case: CaseRecord, action: str) -> str:
        if case.executed_receipt_id is not None:
            return case.executed_receipt_id
        receipt_id = self._executor(case.case_id, action)
        self.execution_calls.append((case.case_id, action))
        return receipt_id

    async def handle_scored_event(self, event: RiskScoredEvent) -> CaseRecord:
        existing = self.store.get_by_event_id(event.event_id)
        if existing is not None:
            # Idempotent replay: terminal or HITL-paused cases never double-execute
            if existing.state in {"CLOSED_LOGGED", "CLOSED_EXECUTED", "CLOSED_REJECTED", "AWAITING_HITL"}:
                return existing
            case = existing
        else:
            case = CaseRecord(
                case_id=f"cas-{uuid.uuid4().hex[:10]}",
                event_id=event.event_id,
                trace_id=event.trace_id,
                author_id=event.author_id,
                post_id=event.post_id,
                state="RECEIVED",
                proposed_action="LOG_ONLY",
            )
            self.store.checkpoint(case, from_state=None, note="event_received")

        # Fast path: LOG_ONLY goes straight to immutable audit sink
        if event.recommended_action == "LOG_ONLY":
            audit_ev = await self.audit.append(
                audit_id=f"aud-{uuid.uuid4().hex[:10]}",
                case_id=case.case_id,
                event_id=case.event_id,
                trace_id=case.trace_id,
                final_state="CLOSED_LOGGED",
                action_taken="LOG_ONLY",
                actor="SYSTEM_FSM",
                hitl_approved=False,
            )
            prev = case.state
            case.state = "CLOSED_LOGGED"
            case.proposed_action = "LOG_ONLY"
            case.action_taken = "LOG_ONLY"
            case.audit_id = audit_ev.audit_id
            self.store.checkpoint(case, from_state=prev, note="log_only_fast_path")
            return case

        # Step 1: Gather context via read-only RBAC-checked MCP sandbox (resume-safe)
        if case.state == "RECEIVED":
            context: dict = {"steps_used": 0, "tokens_used": 0}
            steps = 0
            tokens = 0
            try:
                age_info, steps, tokens = self.mcp.invoke("get_account_age", event.author_id, steps, tokens)
                graph_info, steps, tokens = self.mcp.invoke("get_graph_risk", event.author_id, steps, tokens)
                context.update(age_info)
                context.update(graph_info)
                context["steps_used"] = steps
                context["tokens_used"] = tokens
            except MCPSandboxError as exc:
                context["mcp_error"] = str(exc)
            case.context_snapshot = context
            case.state = "CONTEXT_GATHERED"
            self.store.checkpoint(case, from_state="RECEIVED", note="mcp_context_gathered")

        # Step 2: Deterministic policy check & blast-radius classification
        if case.state == "CONTEXT_GATHERED":
            proposed = decide_enforcement_action(event, case.context_snapshot)
            case.proposed_action = proposed
            case.state = "POLICY_EVALUATED"
            self.store.checkpoint(case, from_state="CONTEXT_GATHERED", note=f"policy={proposed}")

        # Step 3: Pause high-blast-radius actions behind HITL; auto-execute low-blast-radius
        if case.state == "POLICY_EVALUATED":
            if case.proposed_action in HIGH_BLAST_RADIUS_ACTIONS:
                case.state = "AWAITING_HITL"
                self.store.checkpoint(case, from_state="POLICY_EVALUATED", note="paused_for_hitl")
                return case

            receipt = self._execute_once(case, case.proposed_action)
            audit_ev = await self.audit.append(
                audit_id=f"aud-{uuid.uuid4().hex[:10]}",
                case_id=case.case_id,
                event_id=case.event_id,
                trace_id=case.trace_id,
                final_state="CLOSED_EXECUTED",
                action_taken=case.proposed_action,
                actor="SYSTEM_FSM",
                hitl_approved=False,
            )
            case.executed_receipt_id = receipt
            case.action_taken = case.proposed_action
            case.audit_id = audit_ev.audit_id
            case.state = "CLOSED_EXECUTED"
            self.store.checkpoint(case, from_state="POLICY_EVALUATED", note=f"executed:{receipt}")

        return case

    async def apply_hitl_decision(self, case_id: str, decision: HITLDecisionRequest) -> CaseRecord:
        case = self.store.get_by_case_id(case_id)
        if case is None:
            raise KeyError(f"Case not found: {case_id}")
        if case.state in {"CLOSED_EXECUTED", "CLOSED_REJECTED", "CLOSED_LOGGED"}:
            return case
        if case.state != "AWAITING_HITL":
            raise ValueError(f"Case {case_id} is in state '{case.state}', not AWAITING_HITL.")

        if decision.approved:
            receipt = self._execute_once(case, case.proposed_action)
            final_state = "CLOSED_EXECUTED"
            action_taken = case.proposed_action
            case.executed_receipt_id = receipt
            case.hitl_approved = True
        else:
            final_state = "CLOSED_REJECTED"
            action_taken = "HITL_REJECTED_NO_ACTION"
            case.hitl_approved = False

        audit_ev = await self.audit.append(
            audit_id=f"aud-{uuid.uuid4().hex[:10]}",
            case_id=case.case_id,
            event_id=case.event_id,
            trace_id=case.trace_id,
            final_state=final_state,
            action_taken=action_taken,
            actor="HUMAN_REVIEWER",
            hitl_approved=decision.approved,
        )
        case.action_taken = action_taken
        case.audit_id = audit_ev.audit_id
        case.state = final_state  # type: ignore[assignment]
        self.store.checkpoint(
            case,
            from_state="AWAITING_HITL",
            note=f"hitl_reviewer={decision.reviewer_id}:approved={decision.approved}",
        )
        return case
