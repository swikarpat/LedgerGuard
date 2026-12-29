import asyncio
import importlib.util
from pathlib import Path

from fastapi.testclient import TestClient

from ledgerguard.config import Settings
from ledgerguard.main import create_app


def test_http_hitl_and_audit_verify_endpoints(tmp_path):
    settings = Settings(
        wal_db_path=str(tmp_path / "api_wal.db"),
        audit_jsonl_path=str(tmp_path / "api_audit.jsonl"),
        max_steps=4,
        max_tokens=1000,
        broker_enabled=False,
        kafka_bootstrap_servers="unused:9092",
    )
    app = create_app(settings=settings)
    client = TestClient(app)

    assert client.get("/healthz").json()["wal_journal_mode"] == "wal"

    ev = {
        "schema_version": "1.0.0",
        "event_id": "evt-api-1",
        "trace_id": "trc-api-1",
        "author_id": "usr-new-bot-99",
        "post_id": "pst-99",
        "model_tier": "LLM_14B",
        "model_version": "qwen-14b-awq-v1",
        "risk_score": 0.96,
        "confidence": 0.95,
        "categories": ["scam_phishing"],
        "recommended_action": "ESCALATE_TO_DESK",
        "sla_tier": "CRITICAL",
        "ttft_ms": 50.0,
        "queue_wait_ms": 4.0,
        "schema_fallback_used": False,
        "scored_at": "2026-12-29T10:00:00Z",
    }
    r1 = client.post("/v1/events", json=ev)
    assert r1.status_code == 200
    case_id = r1.json()["case_id"]
    assert r1.json()["state"] == "AWAITING_HITL"

    assert len(client.get("/v1/cases?state=AWAITING_HITL").json()) == 1

    r_hitl = client.post(
        f"/v1/cases/{case_id}/hitl",
        json={"approved": True, "reviewer_id": "trust-lead-1", "reason": "confirmed botnet"},
    )
    assert r_hitl.status_code == 200
    assert r_hitl.json()["state"] == "CLOSED_EXECUTED"

    verify = client.get("/v1/audit/verify").json()
    assert verify == {"valid": True, "entries": 1, "detail": "ok"}

    metrics_text = client.get("/metrics").text
    assert "ledgerguard_cases_closed_executed_total 1" in metrics_text
    app.state.fsm.store.close()


def test_golden_set_eval_passes():
    eval_path = Path(__file__).resolve().parents[1] / "evals" / "run_eval.py"
    spec = importlib.util.spec_from_file_location("run_eval", eval_path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)

    passed, failed = asyncio.run(mod.run_golden_eval())
    assert passed == 5
    assert failed == 0
