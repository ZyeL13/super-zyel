import pytest

from evidence_runtime import (Action, BudgetPolicyEnforcer, Check, Claim,
                              Dispute, EvidenceRef, MarketSnapshotProducer,
                              Outcome, ReceiptLedger, StaticEvidenceProducer,
                              Verdict, WitnessGateAdapter, evaluate,
                              witness_check)
from evidence_runtime.cli import run_demo

T0 = "2026-12-29T00:00:00+00:00"
BLOBS = {"commit": b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
         "test_report": b'{"passed": 42, "failed": 0, "total": 42}'}


def make_claim(evidence=None, claim_type="tests_pass",
               required=("commit", "test_report")):
    return Claim(id="CLM-1",
                 action=Action(id="ACT-1", actor="agent", kind="code_change",
                               metadata={"amount": 5, "counterparty": "ci"}),
                 claim_type=claim_type, statement="done",
                 required_evidence=required, evidence=evidence or [],
                 created_at=T0)


def full_claim():
    producer = StaticEvidenceProducer("github", BLOBS)
    claim = make_claim()
    claim.evidence = producer.produce(claim)
    return claim, producer.data()


# --- schema -------------------------------------------------------------
def test_evidence_ref_verify_and_tamper():
    ref = EvidenceRef.from_bytes(id="e1", kind="commit", source="gh",
                                 data=b"abc")
    assert ref.verify(b"abc")
    assert not ref.verify(b"abd")
    assert not ref.verify(b"abcd")


def test_verdict_accepted_impossible_with_bad_checks():
    v = Verdict(outcome=Outcome.ACCEPTED, claim_id="c", claim_hash="h",
                checks=[Check("x", "missing")], rationale="r")
    assert v.validate()
    v2 = Verdict(outcome=Outcome.ACCEPTED, claim_id="c", claim_hash="h",
                 checks=[], rationale="r")
    assert v2.validate()


def test_verdict_reproducibility_hash_ignores_timestamp():
    claim, data = full_claim()
    a = evaluate(claim, data, decided_at=T0)
    b = evaluate(claim, data, decided_at="2027-01-01T00:00:00+00:00")
    assert a.reproducibility_hash() == b.reproducibility_hash()


def test_check_rejects_bad_status():
    with pytest.raises(ValueError):
        Check("x", "maybe")


# --- gate fail-closed ---------------------------------------------------
def test_gate_accepts_complete_verified_evidence():
    claim, data = full_claim()
    assert evaluate(claim, data).outcome is Outcome.ACCEPTED


def test_gate_missing_evidence_needs_evidence():
    assert evaluate(make_claim()).outcome is Outcome.NEEDS_EVIDENCE


def test_gate_partial_evidence_needs_evidence():
    claim = make_claim(evidence=[EvidenceRef.from_bytes(
        id="github:commit", kind="commit", source="gh", data=BLOBS["commit"])])
    v = evaluate(claim, {"github:commit": BLOBS["commit"]})
    assert v.outcome is Outcome.NEEDS_EVIDENCE


def test_gate_unverified_bytes_never_accepted():
    claim, _ = full_claim()
    assert evaluate(claim).outcome is Outcome.NEEDS_EVIDENCE


def test_gate_tampered_evidence_rejected():
    claim, data = full_claim()
    data["github:test_report"] = b'{"passed": 43, "failed": 0}'
    assert evaluate(claim, data).outcome is Outcome.REJECTED


def test_gate_malformed_hash_rejected():
    claim = make_claim(evidence=[EvidenceRef(
        id="e", kind="commit", source="gh", sha256="not-a-hash")],
        required=("commit",))
    assert evaluate(claim, {"e": b"x"}).outcome is Outcome.REJECTED


def test_gate_unknown_claim_type_rejected():
    claim, data = full_claim()
    claim.claim_type = "trust_me"
    assert evaluate(claim, data).outcome is Outcome.REJECTED


def test_gate_no_required_evidence_needs_evidence():
    claim = make_claim(required=())
    assert evaluate(claim).outcome is Outcome.NEEDS_EVIDENCE


def test_gate_extra_check_fail_rejected_missing_needs():
    claim, data = full_claim()
    assert evaluate(claim, data, [Check("witness", "fail")]).outcome \
        is Outcome.REJECTED
    assert evaluate(claim, data, [Check("witness", "missing")]).outcome \
        is Outcome.NEEDS_EVIDENCE


# --- ledger -------------------------------------------------------------
def test_ledger_chain_and_tamper_detection():
    claim, data = full_claim()
    ledger = ReceiptLedger()
    ledger.append(evaluate(claim, data, decided_at=T0), recorded_at=T0)
    ledger.append(evaluate(make_claim(), decided_at=T0), recorded_at=T0)
    assert ledger.verify_chain()
    ledger.receipts[0].outcome = "REJECTED"  # rewrite history
    assert not ledger.verify_chain()


def test_ledger_removal_breaks_chain():
    claim, data = full_claim()
    ledger = ReceiptLedger()
    for _ in range(3):
        ledger.append(evaluate(claim, data, decided_at=T0), recorded_at=T0)
    del ledger.receipts[1]
    assert not ledger.verify_chain()


def test_ledger_jsonl_roundtrip():
    claim, data = full_claim()
    ledger = ReceiptLedger()
    ledger.append(evaluate(claim, data, decided_at=T0), recorded_at=T0)
    restored = ReceiptLedger.from_jsonl(ledger.to_jsonl())
    assert restored.verify_chain()
    assert restored.head_hash() == ledger.head_hash()


# --- dispute ------------------------------------------------------------
def test_dispute_requires_known_evidence_refs():
    d = Dispute(claim_id="CLM-1")
    with pytest.raises(ValueError):
        d.raise_objection("auditor", "nope", [], {"e1"})
    with pytest.raises(ValueError):
        d.raise_objection("auditor", "nope", ["ghost"], {"e1"})
    obj = d.raise_objection("auditor", "see e1", ["e1"], {"e1"})
    assert obj.id == "OBJ-001"


def test_dispute_round_cap():
    d = Dispute(claim_id="CLM-1")
    for _ in range(3):
        d.raise_objection("a", "s", ["e1"], {"e1"})
        d.advance_round()
    with pytest.raises(ValueError):
        d.raise_objection("a", "s", ["e1"], {"e1"})


# --- adapters -----------------------------------------------------------
def test_witness_mapping_fail_closed():
    assert witness_check(verdict="PASS").status == "pass"
    assert witness_check(verdict="REVIEW").status == "missing"
    assert witness_check(verdict="BLOCK").status == "fail"
    assert witness_check(exit_code=0).status == "pass"
    assert witness_check(exit_code=2).status == "missing"
    assert witness_check(exit_code=1).status == "fail"
    assert witness_check(verdict="???").status == "fail"
    assert witness_check().status == "fail"


def test_witness_adapter_unconfigured_and_crashing():
    claim, _ = full_claim()
    assert WitnessGateAdapter().check(claim).status == "missing"
    crashing = WitnessGateAdapter(
        runner=lambda c: (_ for _ in ()).throw(RuntimeError("boom")))
    assert crashing.check(claim).status == "fail"


def test_budget_policy_enforcer():
    policy = BudgetPolicyEnforcer(max_amount=10, allowed_counterparties={"ci"})
    ok = Action(id="a", actor="x", kind="payment",
                metadata={"amount": 5, "counterparty": "ci"})
    over = Action(id="a", actor="x", kind="payment",
                  metadata={"amount": 50, "counterparty": "ci"})
    stranger = Action(id="a", actor="x", kind="payment",
                      metadata={"amount": 5, "counterparty": "evil"})
    blank = Action(id="a", actor="x", kind="payment")
    assert policy.check(ok).status == "pass"
    assert policy.check(over).status == "fail"
    assert policy.check(stranger).status == "fail"
    assert policy.check(blank).status == "missing"


def test_market_snapshot_producer():
    producer = MarketSnapshotProducer({"pool": "P1", "price": 1.5,
                            "volume_24h": 123, "liquidity_usd": 456})
    claim = make_claim(claim_type="action_done",
                       required=("market_snapshot",))
    claim.evidence = producer.produce(claim)
    assert evaluate(claim, producer.data()).outcome is Outcome.ACCEPTED
    other = make_claim()  # does not require a snapshot
    assert producer.produce(other) == []


def test_demo_end_to_end(capsys):
    assert run_demo() == 0
    out = capsys.readouterr().out
    assert "verdict: ACCEPTED" in out
    assert "NEEDS_EVIDENCE" in out
    assert "chain valid: True" in out


# --- audit REJECT regressions (H4 + mediums) ----------------------------
def test_gate_banana_evidence_never_accepts():
    ref = EvidenceRef.from_bytes(id="b", kind="banana", source="x",
                                 data=b"x")
    claim = make_claim(evidence=[ref], required=("banana",))
    assert evaluate(claim, {"b": b"x"}).outcome is Outcome.REJECTED


def test_gate_claimant_cannot_lower_canonical_requirements():
    # tests_pass with only a commit: canonical test_report still owed.
    ref = EvidenceRef.from_bytes(id="c", kind="commit", source="gh",
                                 data=b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    claim = make_claim(evidence=[ref], required=("commit",))
    assert evaluate(claim, {"c": b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}).outcome is \
        Outcome.NEEDS_EVIDENCE
    # bug_fixed declaring nothing still owes commit + test_report.
    claim2 = make_claim(claim_type="bug_fixed", required=())
    assert evaluate(claim2).outcome is Outcome.NEEDS_EVIDENCE
    # action_done with no evidence at all.
    claim3 = make_claim(claim_type="action_done", required=())
    assert evaluate(claim3).outcome is Outcome.NEEDS_EVIDENCE


def test_gate_empty_evidence_bytes_rejected():
    ref = EvidenceRef.from_bytes(id="e", kind="test_report", source="ci",
                                 data=b"")
    claim = make_claim(evidence=[ref], required=("test_report",))
    assert evaluate(claim, {"e": b""}).outcome is Outcome.REJECTED


def test_ledger_refuses_forged_verdict():
    forged = Verdict(outcome=Outcome.ACCEPTED, claim_id="c",
                     claim_hash="a" * 64, checks=[], rationale="trust me")
    with pytest.raises(ValueError, match="invalid verdict"):
        ReceiptLedger().append(forged, recorded_at=T0)


def test_ledger_truncation_detected_only_with_anchor():
    claim, data = full_claim()
    ledger = ReceiptLedger()
    for _ in range(3):
        ledger.append(evaluate(claim, data, decided_at=T0),
                      recorded_at=T0)
    anchor = ledger.anchor()
    assert ledger.verify_chain(anchor=anchor)
    ledger.receipts = ledger.receipts[:1]  # truncate to valid prefix
    assert ledger.verify_chain()  # undetectable without anchor, honest
    assert not ledger.verify_chain(anchor=anchor)
    assert not ledger.verify_chain(expected_length=3)
    assert not ledger.verify_chain(expected_head=anchor[1])


def test_witness_verdict_exit_code_mismatch_fails():
    assert witness_check(verdict="PASS", exit_code=1).status == "fail"
    assert witness_check(verdict="BLOCK", exit_code=0).status == "fail"
    assert witness_check(verdict="PASS", exit_code=0).status == "pass"
    claim, _ = full_claim()
    mismatched = WitnessGateAdapter(runner=lambda c: ("PASS", 1, "ok"))
    assert mismatched.check(claim).status == "fail"
    as_dict = WitnessGateAdapter(
        runner=lambda c: {"verdict": "PASS", "exit_code": 1})
    assert as_dict.check(claim).status == "fail"


def test_budget_nan_and_inf_fail():
    import math
    policy = BudgetPolicyEnforcer(max_amount=10)
    for amount in (math.nan, math.inf, -math.inf, -1, "5", True):
        action = Action(id="a", actor="x", kind="payment",
                        metadata={"amount": amount})
        assert policy.check(action).status == "fail", amount


def test_plan_report_only_earns_credit_for_plan_completed():
    # Audit L12: plan_report is planner-internal; a fabricated blob
    # must not mint generic evidence credit for other claim types.
    import json as _json
    blob = _json.dumps({"plan_id": "P1", "steps": [
        {"step_id": "s1", "outcome": "ACCEPTED",
         "verdict_hash": "a" * 64}]}).encode()
    ref = EvidenceRef.from_bytes(id="ev1", kind="plan_report",
                                 source="mallory", data=blob,
                                 captured_at=T0)
    for claim_type in ("action_done", "fact_asserted"):
        claim = make_claim(evidence=[ref], claim_type=claim_type,
                           required=())
        verdict = evaluate(claim, {"ev1": blob},
                           known_types=(claim_type,))
        assert verdict.outcome is Outcome.REJECTED, claim_type
    claim = make_claim(evidence=[ref], claim_type="plan_completed",
                       required=())
    verdict = evaluate(claim, {"ev1": blob},
                       known_types=("plan_completed",))
    assert verdict.outcome is Outcome.ACCEPTED
