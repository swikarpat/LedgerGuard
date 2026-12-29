import asyncio
import json

from ledgerguard.audit_sink import ImmutableAuditSink, InMemoryAuditPublisher
from ledgerguard.config import Settings
from ledgerguard.fsm import LedgerGuardFSM
from ledgerguard.schemas import HITLDecisionRequest, RiskScoredEvent
from ledgerguard.wal_store import SQLiteWALStore


def _make_fsm(tmp_path):
    settings = Settings(
        wal_db_path=str(tmp_path / "wal.db"),
        audit_jsonl_path=str(tmp_path / "audit.jsonl"),
        max_steps=4,
        max_tokens=1000,
        broker_enabled=False,
        kafka_bootstrap_servers="unused:9092",
    )
    pub = InMemoryAuditPublisher()
    audit = ImmutableAuditSink(settings.audit_jsonl_path, publisher=pub)
    store = SQLiteWALStore(settings.wal_db_path)
    return settings, LedgerGuardFSM(settings, store=store, audit_sink=audit), pub


def _scored(eid: str, author_id: str, action: str, risk: float, categories=None) -> RiskScoredEvent:
    return RiskScoredEvent(
        event_id=eid,
        trace_id=f"trc-{eid}",
        author_id=author_id,
        post_id="pst-1",
        model_tier="LLM_14B",
        model_version="qwen-14b-awq-v1",
        risk_score=risk,
        confidence=0.93,
        categories=categories or [],
        recommended_action=action,  # type: ignore[arg-type]
        sla_tier="CRITICAL",
        ttft_ms=45.0,
        queue_wait_ms=5.0,
        schema_fallback_used=False,
        scored_at="2026-12-29T10:00:00Z",
    )


def test_wal_mode_enabled_and_log_only_fast_path(tmp_path):
    _, fsm, pub = _make_fsm(tmp_path)
    assert fsm.store.journal_mode() == "wal"

    rec = asyncio.run(fsm.handle_scored_event(_scored("e-log", "usr-creator", "LOG_ONLY", 0.1)))
    assert rec.state == "CLOSED_LOGGED"
    assert rec.action_taken == "LOG_ONLY"
    assert len(fsm.execution_calls) == 0
    assert len(pub.messages) == 1
    assert fsm.audit.verify_chain() == (True, 1, "ok")
    fsm.store.close()


def test_hitl_pauses_ban_and_demonetize_then_resumes_idempotently(tmp_path):
    settings, fsm, _ = _make_fsm(tmp_path)

    # BAN_ACCOUNT pauses at AWAITING_HITL without executing
    ban_ev = _scored("e-ban", "usr-new-bot", "ESCALATE_TO_DESK", 0.95, ["scam_phishing"])
    c1 = asyncio.run(fsm.handle_scored_event(ban_ev))
    assert c1.state == "AWAITING_HITL"
    assert c1.proposed_action == "BAN_ACCOUNT"
    assert len(fsm.execution_calls) == 0

    # Replaying same event while paused stays AWAITING_HITL
    c1_replay = asyncio.run(fsm.handle_scored_event(ban_ev))
    assert c1_replay.case_id == c1.case_id
    assert c1_replay.state == "AWAITING_HITL"

    # Human approves -> executes once
    done = asyncio.run(
        fsm.apply_hitl_decision(c1.case_id, HITLDecisionRequest(approved=True, reviewer_id="rev-1"))
    )
    assert done.state == "CLOSED_EXECUTED"
    assert done.hitl_approved is True
    assert len(fsm.execution_calls) == 1

    # Simulate restart by opening a fresh FSM over the SAME SQLite WAL DB and replaying event + HITL
    fsm.store.close()
    restarted_store = SQLiteWALStore(settings.wal_db_path)
    restarted_audit = ImmutableAuditSink(settings.audit_jsonl_path)
    restarted_fsm = LedgerGuardFSM(settings, store=restarted_store, audit_sink=restarted_audit)

    r_after = asyncio.run(restarted_fsm.handle_scored_event(ban_ev))
    h_after = asyncio.run(
        restarted_fsm.apply_hitl_decision(c1.case_id, HITLDecisionRequest(approved=True, reviewer_id="rev-2"))
    )
    assert r_after.state == "CLOSED_EXECUTED"
    assert h_after.executed_receipt_id == done.executed_receipt_id
    assert len(restarted_fsm.execution_calls) == 0  # ZERO double-ban after restart!

    # DEMONETIZE rejected by human -> CLOSED_REJECTED, zero execution
    dem_ev = _scored("e-dem", "usr-creator-9", "ESCALATE_TO_DESK", 0.88, ["monetization_abuse"])
    c2 = asyncio.run(restarted_fsm.handle_scored_event(dem_ev))
    assert c2.state == "AWAITING_HITL"
    assert c2.proposed_action == "DEMONETIZE"
    rej = asyncio.run(
        restarted_fsm.apply_hitl_decision(c2.case_id, HITLDecisionRequest(approved=False, reviewer_id="rev-1", reason="appeal ok"))
    )
    assert rej.state == "CLOSED_REJECTED"
    assert rej.action_taken == "HITL_REJECTED_NO_ACTION"
    assert len(restarted_fsm.execution_calls) == 0
    assert restarted_fsm.audit.verify_chain() == (True, 2, "ok")
    restarted_store.close()


def test_audit_hash_chain_detects_tampering(tmp_path):
    _, fsm, _ = _make_fsm(tmp_path)
    asyncio.run(fsm.handle_scored_event(_scored("e1", "usr-1", "LOG_ONLY", 0.1)))
    asyncio.run(fsm.handle_scored_event(_scored("e2", "usr-2", "LOG_ONLY", 0.1)))
    assert fsm.audit.verify_chain() == (True, 2, "ok")

    audit_file = tmp_path / "audit.jsonl"
    lines = audit_file.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[0])
    tampered["action_taken"] = "TAMPERED_ACTION"
    lines[0] = json.dumps(tampered)
    audit_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok, _, detail = fsm.audit.verify_chain()
    assert ok is False
    assert "tamper" in detail.lower()
    fsm.store.close()
