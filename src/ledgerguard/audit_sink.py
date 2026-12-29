from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Protocol

from ledgerguard.schemas import Actor, ImmutableAuditEvent, utc_now_iso


class AuditPublisher(Protocol):
    async def publish(self, topic: str, key: str, value: dict) -> None: ...


class InMemoryAuditPublisher:
    def __init__(self) -> None:
        self.messages: list[tuple[str, str, dict]] = []

    async def publish(self, topic: str, key: str, value: dict) -> None:
        self.messages.append((topic, key, value))


def compute_entry_hash(prev_hash: str, payload: dict) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(f"{prev_hash}|{canonical}".encode("utf-8")).hexdigest()


class ImmutableAuditSink:
    """Append-only JSONL writer with SHA-256 hash chaining (`prev_hash -> entry_hash`)."""

    def __init__(self, jsonl_path: str, publisher: AuditPublisher | None = None, topic: str = "social.audit.immutable") -> None:
        self._path = Path(jsonl_path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._publisher = publisher
        self._topic = topic
        self._last_hash = self._load_tail_hash()

    def _load_tail_hash(self) -> str:
        if not self._path.exists():
            return "GENESIS"
        last_line = ""
        with self._path.open("r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last_line = line.strip()
        if not last_line:
            return "GENESIS"
        return json.loads(last_line)["entry_hash"]

    async def append(
        self,
        *,
        audit_id: str,
        case_id: str,
        event_id: str,
        trace_id: str,
        final_state: str,
        action_taken: str,
        actor: Actor,
        hitl_approved: bool,
    ) -> ImmutableAuditEvent:
        recorded_at = utc_now_iso()
        hash_payload = {
            "audit_id": audit_id,
            "case_id": case_id,
            "event_id": event_id,
            "trace_id": trace_id,
            "final_state": final_state,
            "action_taken": action_taken,
            "actor": actor,
            "hitl_approved": hitl_approved,
            "recorded_at": recorded_at,
        }
        entry_hash = compute_entry_hash(self._last_hash, hash_payload)
        event = ImmutableAuditEvent(
            prev_hash=self._last_hash,
            entry_hash=entry_hash,
            **hash_payload,
        )
        with self._path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event.model_dump(), sort_keys=True) + "\n")
        self._last_hash = entry_hash

        if self._publisher is not None:
            await self._publisher.publish(self._topic, key=case_id, value=event.model_dump())

        return event

    def verify_chain(self) -> tuple[bool, int, str]:
        """Verifies every record's `prev_hash` and recomputed `entry_hash`."""
        if not self._path.exists():
            return True, 0, "empty"
        prev = "GENESIS"
        count = 0
        with self._path.open("r", encoding="utf-8") as fh:
            for line_no, raw in enumerate(fh, start=1):
                if not raw.strip():
                    continue
                obj = json.loads(raw)
                if obj.get("prev_hash") != prev:
                    return False, count, f"prev_hash mismatch at line {line_no}"
                hash_payload = {
                    "audit_id": obj["audit_id"],
                    "case_id": obj["case_id"],
                    "event_id": obj["event_id"],
                    "trace_id": obj["trace_id"],
                    "final_state": obj["final_state"],
                    "action_taken": obj["action_taken"],
                    "actor": obj["actor"],
                    "hitl_approved": obj["hitl_approved"],
                    "recorded_at": obj["recorded_at"],
                }
                expected = compute_entry_hash(prev, hash_payload)
                if obj.get("entry_hash") != expected:
                    return False, count, f"entry_hash tamper detected at line {line_no}"
                prev = expected
                count += 1
        return True, count, "ok"
