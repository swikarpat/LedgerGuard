import json
from pathlib import Path

from ledgerguard.schemas import ImmutableAuditEvent, RiskScoredEvent

CONTRACT_PATH = Path(__file__).resolve().parents[1] / "contracts" / "contracts-v1.json"


def test_risk_scored_event_matches_contract_v1():
    contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    sample = contract["sample_messages"]["social.risk.scored"]
    spec = contract["topics"]["social.risk.scored"]

    parsed = RiskScoredEvent.model_validate(sample)
    dumped = parsed.model_dump()
    for field in spec["required_fields"]:
        assert field in dumped
    assert parsed.schema_version == contract["contract_version"]


def test_immutable_audit_event_matches_contract_v1():
    contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    sample = contract["sample_messages"]["social.audit.immutable"]
    spec = contract["topics"]["social.audit.immutable"]

    parsed = ImmutableAuditEvent.model_validate(sample)
    dumped = parsed.model_dump()
    for field in spec["required_fields"]:
        assert field in dumped
    assert parsed.actor in spec["enums"]["actor"]
