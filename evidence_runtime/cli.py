"""CLI demo: one end-to-end evidence-first flow.

    python3 -m evidence_runtime          # run the demo
    python3 -m evidence_runtime demo     # same

Flow: agent claims done -> evidence attached -> witness/policy checks
-> gate verdict -> receipt appended to the hash chain. Then the same
claim without evidence -> NEEDS_EVIDENCE -> dispute path (objection
must reference evidence). No LLM anywhere in the verdict path.
"""
from __future__ import annotations

import sys

from .adapters import BudgetPolicyEnforcer, StaticEvidenceProducer
from .gate import evaluate
from .ledger import ReceiptLedger
from .schema import Action, Claim, Dispute, Outcome
from .witness_adapter import WitnessGateAdapter

T0 = "2026-12-29T00:00:00+00:00"  # fixed demo clock: reproducible hashes


def _claim(evidence) -> Claim:
    return Claim(
        id="CLM-001",
        action=Action(id="ACT-001", actor="builder-agent",
                      kind="code_change",
                      description="fix flaky parser test",
                      metadata={"amount": 0, "counterparty": "ci"}),
        claim_type="tests_pass",
        statement="parser tests pass after the fix",
        required_evidence=("commit", "test_report"),
        evidence=evidence, created_at=T0)


def run_demo(out=print) -> int:
    ledger = ReceiptLedger()
    producer = StaticEvidenceProducer(
        "github", {"commit": b"commit abc123 exists on main",
                   "test_report": b"pytest: 42 passed"},
        source="github:ZyeL13/example")
    witness = WitnessGateAdapter(
        runner=lambda claim: ("PASS", "diff respects base contract"))
    policy = BudgetPolicyEnforcer(max_amount=10,
                                  allowed_counterparties={"ci"})

    # 1) Claim with evidence -> gate -> verdict -> receipt.
    claim = _claim([])
    claim.evidence = producer.produce(claim)
    verdict = evaluate(
        claim, evidence_data=producer.data(),
        extra_checks=[witness.check(claim), policy.check(claim.action)],
        decided_at=T0)
    receipt = ledger.append(verdict, recorded_at=T0)
    out(f"[1] claim {claim.id}: {claim.statement}")
    for c in verdict.checks:
        out(f"    check {c.name}: {c.status} ({c.detail})")
    out(f"    verdict: {verdict.outcome.value}")
    out(f"    receipt #{receipt.seq} hash={receipt.hash[:16]}... "
        f"prev={receipt.prev_hash[:16]}...")

    # 2) Same claim, evidence missing -> NEEDS_EVIDENCE, never ACCEPTED.
    bare = _claim([])
    verdict2 = evaluate(bare, extra_checks=[witness.check(bare)],
                        decided_at=T0)
    receipt2 = ledger.append(verdict2, recorded_at=T0)
    out(f"[2] claim {bare.id} without evidence: "
        f"verdict {verdict2.outcome.value} "
        f"(receipt #{receipt2.seq} hash={receipt2.hash[:16]}...)")
    assert verdict2.outcome is Outcome.NEEDS_EVIDENCE

    # 3) Dispute path: objection must reference known evidence.
    dispute = Dispute(claim_id=bare.id)
    known = {e.id for e in claim.evidence}
    try:
        dispute.raise_objection("auditor-agent", "trust me, it fails",
                                [], known)
        out("[3] ERROR: unreferenced objection was admitted")
        return 1
    except ValueError as exc:
        out(f"[3] unreferenced objection rejected: {exc}")
    obj = dispute.raise_objection(
        "auditor-agent", "test report predates the fix commit",
        ["github:test_report"], known)
    out(f"    referenced objection admitted: {obj.id} "
        f"refs={obj.evidence_refs} round={obj.round}")

    out(f"[4] ledger chain valid: {ledger.verify_chain()} "
        f"({len(ledger.receipts)} receipts, "
        f"head={ledger.head_hash()[:16]}...)")
    return 0 if ledger.verify_chain() else 1


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] not in ("demo",):
        print("usage: python3 -m evidence_runtime [demo]", file=sys.stderr)
        return 2
    return run_demo()


if __name__ == "__main__":
    raise SystemExit(main())
