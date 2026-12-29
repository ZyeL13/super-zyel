"""Self-improvement loop: skill patches are claims, judged fail-closed,
never auto-applied."""
import hashlib
import json

import pytest

from evidence_runtime.ledger import ReceiptLedger
from evidence_runtime.schema import Outcome
from evidence_runtime.self_improve import (SkillPatchProposal,
                                           SkillRegistry, apply_proposal,
                                           evaluate_proposal,
                                           make_eval_evidence)

T0 = "2026-12-29T00:00:00+00:00"
SKILL_BODY = "# demo skill\n\nDo the thing with evidence.\n"


@pytest.fixture()
def registry(tmp_path):
    skill_dir = tmp_path / "skills" / "demo-skill"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(SKILL_BODY, encoding="utf-8")
    data = {"skills": [{
        "name": "demo-skill", "version": "0.1.0",
        "path": "demo-skill/SKILL.md",
        "sha256": hashlib.sha256(SKILL_BODY.encode()).hexdigest(),
        "provenance": "own", "status": "active"}]}
    (tmp_path / "skills" / "registry.json").write_text(
        json.dumps(data), encoding="utf-8")
    return SkillRegistry(tmp_path / "skills")


def proposal(registry, pid="IMP-001", report=None, content=None):
    entry = registry.get("demo-skill")
    ref = data = None
    if report is not None:
        ref, data = make_eval_evidence(report, evidence_id=f"eval:{pid}",
                                       captured_at=T0)
    return SkillPatchProposal(
        id=pid, skill_name="demo-skill", base_version=entry.version,
        base_sha256=entry.sha256,
        proposed_content=content or (SKILL_BODY + "\nBetter rule.\n"),
        rationale="eval shows improvement", eval_report=report,
        eval_evidence=ref, eval_data=data, created_at=T0)


IMPROVING = {"metric": "pass_rate", "before": 0.6, "after": 0.8,
             "higher_is_better": True, "n": 40}
REGRESSING = {"metric": "pass_rate", "before": 0.8, "after": 0.6,
              "higher_is_better": True, "n": 40}


def test_registry_verify_clean_and_tamper_detected(registry):
    assert registry.verify() == []
    entry = registry.get("demo-skill")
    (registry.root / entry.path).write_text("tampered\n", encoding="utf-8")
    errors = registry.verify()
    assert len(errors) == 1 and "does not match" in errors[0]


def test_proposal_without_eval_needs_evidence(registry):
    verdict = evaluate_proposal(registry, proposal(registry),
                                decided_at=T0)
    assert verdict.outcome is Outcome.NEEDS_EVIDENCE


def test_proposal_with_regression_rejected(registry):
    verdict = evaluate_proposal(
        registry, proposal(registry, report=REGRESSING), decided_at=T0)
    assert verdict.outcome is Outcome.REJECTED


def test_tampered_eval_evidence_rejected(registry):
    p = proposal(registry, report=IMPROVING)
    p.eval_data = b'{"metric":"pass_rate","before":0.1,"after":0.99}'
    verdict = evaluate_proposal(registry, p, decided_at=T0)
    assert verdict.outcome is Outcome.REJECTED


def test_improvement_accepted_but_not_auto_applied(registry):
    p = proposal(registry, report=IMPROVING)
    verdict = evaluate_proposal(registry, p, decided_at=T0)
    assert verdict.outcome is Outcome.ACCEPTED
    ledger = ReceiptLedger()
    with pytest.raises(PermissionError, match="never auto-applied"):
        apply_proposal(registry, p, verdict, ledger, recorded_at=T0)
    # Nothing changed on disk.
    assert registry.get("demo-skill").version == "0.1.0"
    assert registry.verify() == []
    assert ledger.receipts == []


def test_base_hash_drift_refused(registry):
    p = proposal(registry, report=IMPROVING)
    verdict = evaluate_proposal(registry, p, decided_at=T0)
    assert verdict.outcome is Outcome.ACCEPTED
    # Skill legitimately updated after evaluation: registry hash moves.
    entry = registry.get("demo-skill")
    new_body = SKILL_BODY + "\nSomeone else's approved change.\n"
    (registry.root / entry.path).write_text(new_body, encoding="utf-8")
    entry.sha256 = hashlib.sha256(new_body.encode()).hexdigest()
    entry.version = "0.1.1"
    registry.save()
    with pytest.raises(ValueError, match="base hash drift"):
        apply_proposal(registry, p, verdict, ReceiptLedger(),
                       human_approved=True, recorded_at=T0)


def test_apply_with_approval_updates_skill_registry_and_receipt(registry):
    p = proposal(registry, report=IMPROVING)
    verdict = evaluate_proposal(registry, p, decided_at=T0)
    ledger = ReceiptLedger()
    receipt = apply_proposal(registry, p, verdict, ledger,
                             human_approved=True, recorded_at=T0)
    entry = registry.get("demo-skill")
    assert entry.version == "0.1.1"
    assert (registry.root / entry.path).read_text(
        encoding="utf-8") == p.proposed_content
    # Registry on disk was updated and verifies clean after reload.
    reloaded = SkillRegistry(registry.root)
    assert reloaded.get("demo-skill").version == "0.1.1"
    assert reloaded.verify() == []
    assert receipt.outcome == "ACCEPTED"
    assert receipt.claim_id == p.id
    assert ledger.verify_chain()


def test_unknown_skill_and_identical_content_rejected(registry):
    entry = registry.get("demo-skill")
    p = proposal(registry, report=IMPROVING, content=SKILL_BODY)
    assert evaluate_proposal(registry, p,
                             decided_at=T0).outcome is Outcome.REJECTED
    p2 = proposal(registry, pid="IMP-002", report=IMPROVING)
    p2.skill_name = "no-such-skill"
    p2.base_sha256 = entry.sha256
    assert evaluate_proposal(registry, p2,
                             decided_at=T0).outcome is Outcome.REJECTED


def test_eval_report_must_match_hashed_evidence(registry):
    # Caller claims improvement in the dict, but the hashed evidence
    # is a regressing report. The hashed report is the only one that
    # counts, so this must not be ACCEPTED.
    p = proposal(registry, report=REGRESSING)
    p.eval_report = IMPROVING
    verdict = evaluate_proposal(registry, p, decided_at=T0)
    assert verdict.outcome is Outcome.REJECTED


def test_tiny_eval_sample_rejected(registry):
    tiny = dict(IMPROVING, n=1)
    verdict = evaluate_proposal(
        registry, proposal(registry, report=tiny), decided_at=T0)
    assert verdict.outcome is Outcome.REJECTED


def test_verdict_reuse_with_same_id_refused(registry):
    # An ACCEPTED verdict for one proposal cannot apply a different
    # proposal that merely reuses the same id.
    p1 = proposal(registry, report=IMPROVING)
    verdict = evaluate_proposal(registry, p1, decided_at=T0)
    assert verdict.outcome is Outcome.ACCEPTED
    p2 = proposal(registry, report=IMPROVING,
                  content=SKILL_BODY + "\nSneaky different change.\n")
    assert p2.id == p1.id
    with pytest.raises(ValueError, match="claim_hash"):
        apply_proposal(registry, p2, verdict, ReceiptLedger(),
                       human_approved=True, recorded_at=T0)
    assert registry.get("demo-skill").version == "0.1.0"
    assert registry.verify() == []
