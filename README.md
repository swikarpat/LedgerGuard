# LedgerGuard (Team C) — Deterministic Enforcement FSM, HITL & Immutable Audit

Downstream safety and compliance service for the **Social AI Trust & Safety** ecosystem (`eventshield` → `pulseserve` → **`ledgerguard`**).
Consumes recommendations from `social.risk.scored` (never trusting an LLM with direct write permissions), persists every state transition to a **Team C-private SQLite/WAL database**, gathers context via **read-only RBAC-checked MCP tool stubs**, pauses high-blast-radius actions (`BAN_ACCOUNT`, `DEMONETIZE`) behind a **Human-in-the-Loop (HITL)** gate, and writes SHA-256 hash-chained receipts to `social.audit.immutable` (and local append-only JSONL).

## Architecture

```text
[ social.risk.scored ] (key=author_id)
          |
          v
  +-------+--------------------------+
  | LOG_ONLY                         | ESCALATE_TO_DESK / FLAG_FOR_REVIEW
  v                                  v
[ CLOSED_LOGGED ]           [ Deterministic FSM + SQLite WAL ]
  |                           1. RECEIVED (WAL checkpoint)
  |                           2. CONTEXT_GATHERED (read-only MCP: age + graph risk,
  |                              RBAC + step/token budget enforced)
  |                           3. POLICY_EVALUATED
  |                              • Low blast-radius -> AUTO execute (WARN/LIMIT_REACH)
  |                              • High blast-radius (BAN_ACCOUNT / DEMONETIZE)
  |                                -> AWAITING_HITL (POST /v1/cases/{id}/hitl)
  |                           4. CLOSED_EXECUTED | CLOSED_REJECTED (idempotent!)
  +------------+---------------------+
               v
[ Append-Only Hash-Chained Audit Sink ]
  (JSONL + social.audit.immutable, prev_hash -> entry_hash)
```

## Failure Modes & Mitigations

| Failure Mode | Mitigation |
| :--- | :--- |
| Pod restarts mid-enforcement / duplicate replay | SQLite/WAL checkpoints persist `state` and `executed_action_id`; replaying the same `event_id` returns the existing case without double-executing bans or emitting duplicate audit entries. |
| Rogue / prompt-injected tool call | MCP sandbox enforces strict RBAC allow-list (`read_only=True` only), rejecting any write/delete tool call and bounding step & token budgets. |
| Irreversible false-positive ban | `BAN_ACCOUNT` and `DEMONETIZE` always pause at `AWAITING_HITL` until a human reviewer approves or rejects via `POST /v1/cases/{id}/hitl`. |
| Audit tampering | Every JSONL entry stores `prev_hash` + `entry_hash` (SHA-256 chain); `GET /v1/audit/verify` checks chain integrity end-to-end. |

## Local Setup, Tests & Golden-Set Eval

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pytest -q
PYTHONPATH=src python3 evals/run_eval.py
```

### Run API Locally

```bash
cp .env.example .env
uvicorn ledgerguard.main:app --reload --port 8082
```

### Docker Compose (Shared `social-ai-net`)

```bash
docker network create social-ai-net
docker compose up -d --build
```
