from __future__ import annotations

import asyncio
import json
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from fastapi.responses import PlainTextResponse

from ledgerguard.config import Settings, load_settings
from ledgerguard.fsm import LedgerGuardFSM
from ledgerguard.schemas import CaseRecord, HITLDecisionRequest, RiskScoredEvent

logger = logging.getLogger(__name__)


async def _kafka_loop(settings: Settings, fsm: LedgerGuardFSM, stop_event: asyncio.Event) -> None:
    from aiokafka import AIOKafkaConsumer

    consumer = AIOKafkaConsumer(
        settings.topic_scored,
        bootstrap_servers=settings.kafka_bootstrap_servers,
        group_id=settings.consumer_group,
        value_deserializer=lambda b: json.loads(b.decode("utf-8")),
        enable_auto_commit=True,
    )
    await consumer.start()
    try:
        while not stop_event.is_set():
            batches = await consumer.getmany(timeout_ms=250, max_records=32)
            for _tp, msgs in batches.items():
                for msg in msgs:
                    try:
                        ev = RiskScoredEvent.model_validate(msg.value)
                        await fsm.handle_scored_event(ev)
                    except Exception as exc:
                        logger.warning("Skipping invalid risk.scored message: %s", exc)
    finally:
        await consumer.stop()


def create_app(fsm: LedgerGuardFSM | None = None, settings: Settings | None = None) -> FastAPI:
    cfg = settings or load_settings()
    active_fsm = fsm or LedgerGuardFSM(cfg)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        stop_event = asyncio.Event()
        bg_task = None
        if cfg.broker_enabled:
            bg_task = asyncio.create_task(_kafka_loop(cfg, active_fsm, stop_event))
        yield
        if bg_task is not None:
            stop_event.set()
            bg_task.cancel()
            try:
                await bg_task
            except asyncio.CancelledError:
                pass

    app = FastAPI(title="LedgerGuard", version="1.0.0", lifespan=lifespan)
    app.state.fsm = active_fsm

    @app.get("/healthz")
    async def healthz() -> dict:
        ok, count, msg = active_fsm.audit.verify_chain()
        return {
            "status": "ok",
            "service": "ledgerguard",
            "wal_journal_mode": active_fsm.store.journal_mode(),
            "audit_chain_ok": ok,
            "audit_entries": count,
            "audit_status": msg,
        }

    @app.get("/metrics", response_class=PlainTextResponse)
    async def metrics() -> str:
        awaiting = len(active_fsm.store.list_cases(state="AWAITING_HITL"))
        closed_exec = len(active_fsm.store.list_cases(state="CLOSED_EXECUTED"))
        closed_log = len(active_fsm.store.list_cases(state="CLOSED_LOGGED"))
        closed_rej = len(active_fsm.store.list_cases(state="CLOSED_REJECTED"))
        return "\n".join(
            [
                f"ledgerguard_cases_awaiting_hitl {awaiting}",
                f"ledgerguard_cases_closed_executed_total {closed_exec}",
                f"ledgerguard_cases_closed_logged_total {closed_log}",
                f"ledgerguard_cases_closed_rejected_total {closed_rej}",
            ]
        ) + "\n"

    @app.post("/v1/events", response_model=CaseRecord)
    async def ingest_scored(event: RiskScoredEvent) -> CaseRecord:
        return await active_fsm.handle_scored_event(event)

    @app.get("/v1/cases", response_model=list[CaseRecord])
    async def list_cases(state: str | None = None) -> list[CaseRecord]:
        return active_fsm.store.list_cases(state=state)

    @app.get("/v1/cases/{case_id}", response_model=CaseRecord)
    async def get_case(case_id: str) -> CaseRecord:
        rec = active_fsm.store.get_by_case_id(case_id)
        if rec is None:
            raise HTTPException(status_code=404, detail="Case not found")
        return rec

    @app.post("/v1/cases/{case_id}/hitl", response_model=CaseRecord)
    async def submit_hitl(case_id: str, decision: HITLDecisionRequest) -> CaseRecord:
        try:
            return await active_fsm.apply_hitl_decision(case_id, decision)
        except KeyError:
            raise HTTPException(status_code=404, detail="Case not found")
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc))

    @app.get("/v1/audit/verify")
    async def verify_audit() -> dict:
        ok, count, detail = active_fsm.audit.verify_chain()
        return {"valid": ok, "entries": count, "detail": detail}

    return app


app = create_app()
