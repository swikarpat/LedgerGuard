from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

CONTRACT_VERSION = "1.0.0"

ModelTier = Literal["SLM_3B", "LLM_14B", "CACHE", "FALLBACK"]
RecommendedAction = Literal["LOG_ONLY", "FLAG_FOR_REVIEW", "ESCALATE_TO_DESK"]
SLATier = Literal["CRITICAL", "STANDARD"]
Actor = Literal["SYSTEM_FSM", "HUMAN_REVIEWER"]

FSMState = Literal[
    "RECEIVED",
    "CONTEXT_GATHERED",
    "POLICY_EVALUATED",
    "AWAITING_HITL",
    "CLOSED_LOGGED",
    "CLOSED_EXECUTED",
    "CLOSED_REJECTED",
]

ProposedEnforcementAction = Literal[
    "LOG_ONLY",
    "WARN_USER",
    "LIMIT_REACH",
    "BAN_ACCOUNT",
    "DEMONETIZE",
]

HIGH_BLAST_RADIUS_ACTIONS: frozenset[str] = frozenset({"BAN_ACCOUNT", "DEMONETIZE"})


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class RiskScoredEvent(BaseModel):
    """Consumed from `social.risk.scored` (matches contracts-v1.json)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = CONTRACT_VERSION
    event_id: str
    trace_id: str
    author_id: str
    post_id: str
    model_tier: ModelTier
    model_version: str
    risk_score: float = Field(ge=0.0, le=1.0)
    confidence: float = Field(ge=0.0, le=1.0)
    categories: list[str]
    recommended_action: RecommendedAction
    sla_tier: SLATier
    ttft_ms: float = Field(ge=0.0)
    queue_wait_ms: float = Field(ge=0.0)
    schema_fallback_used: bool
    scored_at: str


class ImmutableAuditEvent(BaseModel):
    """Published to `social.audit.immutable` (matches contracts-v1.json)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = CONTRACT_VERSION
    audit_id: str
    case_id: str
    event_id: str
    trace_id: str
    final_state: str
    action_taken: str
    actor: Actor
    hitl_approved: bool
    prev_hash: str
    entry_hash: str
    recorded_at: str = Field(default_factory=utc_now_iso)


class HITLDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approved: bool
    reviewer_id: str = Field(min_length=1, max_length=128)
    reason: str = Field(default="", max_length=512)


class CaseRecord(BaseModel):
    case_id: str
    event_id: str
    trace_id: str
    author_id: str
    post_id: str
    state: FSMState
    proposed_action: ProposedEnforcementAction
    action_taken: str | None = None
    executed_receipt_id: str | None = None
    hitl_approved: bool = False
    context_snapshot: dict = Field(default_factory=dict)
    audit_id: str | None = None
    updated_at: str = Field(default_factory=utc_now_iso)
