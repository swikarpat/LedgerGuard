from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    wal_db_path: str
    audit_jsonl_path: str
    max_steps: int
    max_tokens: int
    broker_enabled: bool
    kafka_bootstrap_servers: str
    topic_scored: str = "social.risk.scored"
    topic_audit: str = "social.audit.immutable"
    consumer_group: str = "ledgerguard-fsm"


def load_settings() -> Settings:
    return Settings(
        wal_db_path=os.getenv("LEDGERGUARD_WAL_DB_PATH", "./data/ledgerguard_wal.db"),
        audit_jsonl_path=os.getenv("LEDGERGUARD_AUDIT_JSONL_PATH", "./data/audit_immutable.jsonl"),
        max_steps=int(os.getenv("LEDGERGUARD_MAX_STEPS", "4")),
        max_tokens=int(os.getenv("LEDGERGUARD_MAX_TOKENS", "1000")),
        broker_enabled=os.getenv("LEDGERGUARD_BROKER_ENABLED", "false").strip().lower() in {"1", "true", "yes"},
        kafka_bootstrap_servers=os.getenv("KAFKA_BOOTSTRAP_SERVERS", "redpanda:9092").strip(),
    )
