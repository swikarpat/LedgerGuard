from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from ledgerguard.schemas import CaseRecord, utc_now_iso


class SQLiteWALStore:
    """Team C-private SQLite checkpoint store running in WAL mode.

    Persists every FSM transition and execution receipt so restarts and duplicate
    replays never double-execute bans or demonetizations.
    """

    def __init__(self, db_path: str) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self._db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        cur = self._conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL;")
        cur.execute("PRAGMA synchronous=FULL;")
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS fsm_cases (
                case_id TEXT PRIMARY KEY,
                event_id TEXT UNIQUE NOT NULL,
                trace_id TEXT NOT NULL,
                author_id TEXT NOT NULL,
                post_id TEXT NOT NULL,
                state TEXT NOT NULL,
                proposed_action TEXT NOT NULL,
                action_taken TEXT,
                executed_receipt_id TEXT,
                hitl_approved INTEGER NOT NULL DEFAULT 0,
                context_snapshot TEXT NOT NULL DEFAULT '{}',
                audit_id TEXT,
                updated_at TEXT NOT NULL
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS wal_transitions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id TEXT NOT NULL,
                from_state TEXT,
                to_state TEXT NOT NULL,
                note TEXT,
                ts TEXT NOT NULL
            )
            """
        )
        self._conn.commit()

    def get_by_event_id(self, event_id: str) -> CaseRecord | None:
        row = self._conn.execute("SELECT * FROM fsm_cases WHERE event_id = ?", (event_id,)).fetchone()
        return self._row_to_case(row) if row else None

    def get_by_case_id(self, case_id: str) -> CaseRecord | None:
        row = self._conn.execute("SELECT * FROM fsm_cases WHERE case_id = ?", (case_id,)).fetchone()
        return self._row_to_case(row) if row else None

    def list_cases(self, state: str | None = None) -> list[CaseRecord]:
        if state:
            rows = self._conn.execute(
                "SELECT * FROM fsm_cases WHERE state = ? ORDER BY updated_at DESC",
                (state,),
            ).fetchall()
        else:
            rows = self._conn.execute("SELECT * FROM fsm_cases ORDER BY updated_at DESC").fetchall()
        return [self._row_to_case(r) for r in rows]

    def checkpoint(self, case: CaseRecord, from_state: str | None, note: str = "") -> None:
        case.updated_at = utc_now_iso()
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO fsm_cases (
                    case_id, event_id, trace_id, author_id, post_id, state,
                    proposed_action, action_taken, executed_receipt_id,
                    hitl_approved, context_snapshot, audit_id, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(case_id) DO UPDATE SET
                    state = excluded.state,
                    proposed_action = excluded.proposed_action,
                    action_taken = excluded.action_taken,
                    executed_receipt_id = excluded.executed_receipt_id,
                    hitl_approved = excluded.hitl_approved,
                    context_snapshot = excluded.context_snapshot,
                    audit_id = excluded.audit_id,
                    updated_at = excluded.updated_at
                """,
                (
                    case.case_id,
                    case.event_id,
                    case.trace_id,
                    case.author_id,
                    case.post_id,
                    case.state,
                    case.proposed_action,
                    case.action_taken,
                    case.executed_receipt_id,
                    1 if case.hitl_approved else 0,
                    json.dumps(case.context_snapshot),
                    case.audit_id,
                    case.updated_at,
                ),
            )
            self._conn.execute(
                "INSERT INTO wal_transitions (case_id, from_state, to_state, note, ts) VALUES (?, ?, ?, ?, ?)",
                (case.case_id, from_state, case.state, note, case.updated_at),
            )

    def transition_count(self, case_id: str) -> int:
        row = self._conn.execute(
            "SELECT COUNT(*) AS c FROM wal_transitions WHERE case_id = ?",
            (case_id,),
        ).fetchone()
        return int(row["c"]) if row else 0

    def journal_mode(self) -> str:
        row = self._conn.execute("PRAGMA journal_mode;").fetchone()
        return str(row[0]).lower() if row else ""

    def close(self) -> None:
        self._conn.close()

    @staticmethod
    def _row_to_case(row: sqlite3.Row) -> CaseRecord:
        return CaseRecord(
            case_id=row["case_id"],
            event_id=row["event_id"],
            trace_id=row["trace_id"],
            author_id=row["author_id"],
            post_id=row["post_id"],
            state=row["state"],
            proposed_action=row["proposed_action"],
            action_taken=row["action_taken"],
            executed_receipt_id=row["executed_receipt_id"],
            hitl_approved=bool(row["hitl_approved"]),
            context_snapshot=json.loads(row["context_snapshot"]),
            audit_id=row["audit_id"],
            updated_at=row["updated_at"],
        )
