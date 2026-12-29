"""Offline golden-set regression runner for LedgerGuard FSM policy & HITL gating."""

from __future__ import annotations

import asyncio
import json
import tempfile
from pathlib import Path

from ledgerguard.config import Settings
from ledgerguard.fsm import LedgerGuardFSM
from ledgerguard.schemas import RiskScoredEvent


async def run_golden_eval(golden_path: Path | None = None) -> tuple[int, int]:
    path = golden_path or (Path(__file__).resolve().parent / "golden_set.json")
    cases = json.loads(path.read_text(encoding="utf-8"))
    passed = 0
    failed = 0

    with tempfile.TemporaryDirectory() as tmp:
        settings = Settings(
            wal_db_path=f"{tmp}/eval_wal.db",
            audit_jsonl_path=f"{tmp}/eval_audit.jsonl",
            max_steps=4,
            max_tokens=1000,
            broker_enabled=False,
            kafka_bootstrap_servers="unused:9092",
        )
        fsm = LedgerGuardFSM(settings)
        try:
            for item in cases:
                ev = RiskScoredEvent.model_validate(item["event"])
                rec = await fsm.handle_scored_event(ev)
                ok = (rec.state == item["expected_state"]) and (rec.proposed_action == item["expected_action"])
                status = "PASS" if ok else "FAIL"
                print(f"[{status}] {item['name']:44s} state={rec.state:16s} proposed={rec.proposed_action}")
                if ok:
                    passed += 1
                else:
                    failed += 1
            chain_ok, entries, detail = fsm.audit.verify_chain()
            print(f"Audit chain: valid={chain_ok} entries={entries} detail={detail}")
            if not chain_ok:
                failed += 1
        finally:
            fsm.store.close()

    return passed, failed


if __name__ == "__main__":
    p, f = asyncio.run(run_golden_eval())
    print(f"\nGolden Eval Summary: {p} passed, {f} failed")
    raise SystemExit(1 if f else 0)
