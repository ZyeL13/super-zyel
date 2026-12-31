"""Cycle artifacts (audit d97dafb N1) + README CLI commands (N2),
hardened after journal audit 7a974e8 (M1/M2 + L1/L2/L3).

N1: a receipt alone is opaque; the committed cycle artifact must let
a verifier recompute claim/verdict/receipt binding from contents,
and a hand-forged receipt must FAIL. The backfilled IMP-REAL-001
artifact is reconstructed and must say so: PASS_WITH_RECONSTRUCTION
_GAP, never plain PASS.

M1: the reconstruction-gap status was self-declared -- a forged
receipt plus a bare declaration reached exit 0. Now the declaration
is fully validated and the gap status exits 3, never 0: a
declaration is not provenance.

M2: apply_and_record_cycle applied before validating the artifact
target, so an unsafe id or planted cycles/ symlink left an applied
cycle with no artifact. Emission is pre-validated and rolled back.

N2/L3: README CLI commands exit as documented at HEAD (verify-cycle
on the reconstructed artifact exits 3); extra arguments are usage
errors (exit 2), never silently ignored.
"""
import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

from evidence_runtime import cycle as cycle_mod
from evidence_runtime.cli import (_DEMO_PROPOSED, _demo_registry, main,
                                  run_verify_cycle)
from evidence_runtime.cycle import (apply_and_record_cycle,
                                    load_cycle_artifact,
                                    verify_cycle_artifact,
                                    write_cycle_artifact)
from evidence_runtime.eval_runner import TrustedEvalRunner
from evidence_runtime.ledger import ReceiptLedger
from evidence_runtime.schema import Receipt, sha256_hex
from evidence_runtime.self_improve import (SkillPatchProposal,
                                           SkillRegistry,
                                           evaluate_proposal)

ROOT = Path(__file__).resolve().parent.parent
T0 = "2026-12-29T00:00:00+00:00"


@pytest.fixture()
def applied_cycle(tmp_path):
    """A genuine applied cycle in a scratch registry + its artifact."""
    registry = _demo_registry(tmp_path / "skills")
    entry = registry.get("demo-claims")
    proposal = SkillPatchProposal(
        id="IMP-T01", skill_name=entry.name,
        base_version=entry.version, base_sha256=entry.sha256,
        proposed_content=_DEMO_PROPOSED, rationale="add eval rule",
        diff_summary="add eval-evidence rule", created_at=T0)
    TrustedEvalRunner(registry).evaluate_proposal(
        proposal, evidence_id="eval:IMP-T01", captured_at=T0)
    verdict = evaluate_proposal(registry, proposal, decided_at=T0)
    receipt, path = apply_and_record_cycle(
        registry, proposal, verdict, ReceiptLedger(),
        human_approved=True, approved_by="test-operator",
        approved_at=T0, recorded_at=T0)
    return registry, proposal, verdict, receipt, path


def test_cycle_artifact_roundtrip_passes(applied_cycle):
    registry, _, _, _, path = applied_cycle
    assert path == registry.root / "cycles" / "IMP-T01.json"
    result = verify_cycle_artifact(load_cycle_artifact(path), registry)
    # Boolean approval: PASS-LEGACY, never plain PASS (M5/N1).
    assert result["status"] == "PASS-LEGACY", result["checks"]
    assert result["approval_anchoring"] == "legacy-attestation"
    non_pass = {c["name"]: c["status"] for c in result["checks"]
                if c["status"] != "pass"}
    assert non_pass == {"approval:anchoring": "legacy"}


def test_forged_receipt_fails_verification(applied_cycle):
    registry, _, _, _, path = applied_cycle
    artifact = load_cycle_artifact(path)
    # The audit's forgery: invented verdict_hash, receipt hash
    # recomputed so the receipt is internally consistent.
    forged = Receipt(seq=1, claim_id="IMP-T01", outcome="ACCEPTED",
                     verdict_hash="a" * 64, prev_hash="0" * 64,
                     recorded_at=T0)
    forged.hash = forged.compute_hash()
    artifact["receipt"] = forged.to_dict()
    result = verify_cycle_artifact(artifact, registry)
    assert result["status"] == "FAIL"
    failed = {c["name"] for c in result["checks"]
              if c["status"] == "fail"}
    assert failed == {"receipt:verdict_binding"}


def test_tampered_verdict_and_eval_fail(applied_cycle):
    registry, _, _, _, path = applied_cycle
    base = load_cycle_artifact(path)

    tampered = copy.deepcopy(base)
    tampered["verdict"]["checks"][0]["detail"] = "edited afterwards"
    assert verify_cycle_artifact(tampered, registry)["status"] == "FAIL"

    tampered = copy.deepcopy(base)
    tampered["eval"]["report"]["after"] = 1.0
    tampered["eval"]["report"]["before"] = 0.0  # inflated improvement
    result = verify_cycle_artifact(tampered, registry)
    assert result["status"] == "FAIL"

    tampered = copy.deepcopy(base)
    tampered["proposal"]["proposed_content"] += "\nSneaky extra rule.\n"
    result = verify_cycle_artifact(tampered, registry)
    assert result["status"] == "FAIL"

    tampered = copy.deepcopy(base)
    tampered["approval"]["human_approved"] = "yes"
    assert verify_cycle_artifact(tampered, registry)["status"] == "FAIL"


def test_malformed_artifact_fails_closed():
    for bad in (None, [], {}, {"format": "nope", "version": 1},
                {"format": "super-zyel/cycle-artifact", "version": 1}):
        assert verify_cycle_artifact(bad)["status"] == "FAIL"


def test_unsafe_proposal_id_refused_as_filename(applied_cycle):
    registry, proposal, verdict, receipt, _ = applied_cycle
    proposal.id = "../escape"
    with pytest.raises(ValueError):
        write_cycle_artifact(registry, proposal, verdict, receipt,
                             base_content="x", approved_by="op")


def test_backfilled_imp_real_001_is_honest_gap():
    path = ROOT / "skills" / "cycles" / "IMP-REAL-001.json"
    artifact = load_cycle_artifact(path)
    registry = SkillRegistry(ROOT / "skills")
    result = verify_cycle_artifact(artifact, registry)
    # Exactly one failing check: the original receipt cannot bind to
    # the reconstructed verdict, and the artifact declares that.
    assert result["status"] == "PASS_WITH_RECONSTRUCTION_GAP"
    failed = [c["name"] for c in result["checks"]
              if c["status"] == "fail"]
    assert failed == ["receipt:verdict_binding"]
    # Legacy approval is named in the checks, not hidden by gap.
    assert result["approval_anchoring"] == "legacy-attestation"
    recon = artifact["reconstruction"]
    assert recon["original_verdict_hash_reproducible"] is False
    assert recon["original_verdict_hash"].startswith("827116a6")
    # L2: rebuilt fields named completely, base cited at a public
    # commit that exists (504a2c6), not a local-only hash.
    for field in ("proposal.rationale", "eval.evidence_id",
                  "eval.evidence_source", "verdict.checks",
                  "approval.approved_by", "proposal.created_at",
                  "eval.evidence_captured_at", "verdict.decided_at",
                  "approval.approved_at"):
        assert field in recon["reconstructed_fields"]
    assert "504a2c6" in recon["note"]
    assert "69f38f8" not in recon["note"]
    assert artifact["receipt"]["hash"].startswith("de1de0e4")
    assert artifact["approval"]["approved_at"] is None
    # Committed contents are the real base -> v0.1.1 pair.
    assert sha256_hex(artifact["proposal"]["proposed_content"]) == \
        registry.get("evidence-first-claims").sha256
    report = artifact["eval"]["report"]
    assert report["n"] == 12 and report["after"] == 1.0
    assert abs(report["before"] - 10 / 12) < 1e-9
    # Stripping the reconstruction declaration turns the gap into FAIL:
    # the gap status is earned by declaring it, not by the mismatch.
    stripped = copy.deepcopy(artifact)
    del stripped["reconstruction"]
    assert verify_cycle_artifact(stripped, registry)["status"] == "FAIL"


@pytest.mark.parametrize("argv", [
    [],
    ["demo"],
    ["improve-demo"],
    ["eval"],
    ["memory-demo"],
    ["working-demo"],
    ["calibration-demo"],
    ["plan-demo"],
    ["identity-demo"],
    ["checkpoint-demo"],
])
def test_readme_cli_commands_exit_zero(argv):
    proc = subprocess.run(
        [sys.executable, "-m", "evidence_runtime", *argv],
        cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_verify_cycle_gap_exits_three_not_zero():
    # M1: the reconstructed IMP-REAL-001 artifact is a gap, and
    # automation must never read it as a pass.
    proc = subprocess.run(
        [sys.executable, "-m", "evidence_runtime", "verify-cycle",
         "skills/cycles/IMP-REAL-001.json"],
        cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert proc.returncode == 3, proc.stdout + proc.stderr
    assert "PASS_WITH_RECONSTRUCTION_GAP" in proc.stdout


@pytest.mark.parametrize("argv", [
    ["demo", "extra"],
    ["improve-demo", "extra"],
    ["eval", "extra"],
    ["memory-demo", "extra"],
    ["working-demo", "extra"],
    ["calibration-demo", "extra"],
    ["plan-demo", "extra"],
    ["identity-demo", "extra"],
    ["checkpoint-demo", "extra"],
    ["verify-bundle"],
    ["verify-bundle", "a.json", "extra"],
    ["verify-cycle"],
    ["verify-cycle", "a.json", "extra"],
    ["bogus-command"],
])
def test_cli_extra_args_are_usage_errors(argv):
    # L3: extra arguments exit 2, never silently ignored.
    assert main(argv) == 2


# --- M1: reconstruction declaration is not provenance ---

def _forged_artifact(applied_cycle):
    registry, _, _, _, path = applied_cycle
    artifact = load_cycle_artifact(path)
    forged = Receipt(seq=1, claim_id="IMP-T01", outcome="ACCEPTED",
                     verdict_hash="a" * 64, prev_hash="0" * 64,
                     recorded_at=T0)
    forged.hash = forged.compute_hash()
    artifact["receipt"] = forged.to_dict()
    return registry, artifact


def _valid_declaration():
    return {
        "original_verdict_hash": "a" * 64,
        "original_verdict_hash_reproducible": False,
        "reconstructed_fields": ["verdict.decided_at"],
        "reconstructed_at": "2026-12-30T00:00:00+00:00",
        "note": "original metadata was not preserved",
    }


def test_forged_receipt_bare_declaration_fails(applied_cycle):
    # The exact M1 forgery: forged receipt + one-field declaration.
    registry, artifact = _forged_artifact(applied_cycle)
    artifact["reconstruction"] = {
        "original_verdict_hash_reproducible": False}
    result = verify_cycle_artifact(artifact, registry)
    assert result["status"] == "FAIL"
    failed = {c["name"] for c in result["checks"]
              if c["status"] != "pass"}
    assert "reconstruction:declaration" in failed


def test_forged_receipt_full_declaration_is_gap_never_pass(
        applied_cycle, tmp_path):
    # Even a fully formed declaration only downgrades FAIL to the
    # gap status, and the CLI exits 3 for it -- never 0.
    registry, artifact = _forged_artifact(applied_cycle)
    artifact["reconstruction"] = _valid_declaration()
    result = verify_cycle_artifact(artifact, registry)
    assert result["status"] == "PASS_WITH_RECONSTRUCTION_GAP"
    # Same shape against the repo registry via the CLI path: use
    # the committed IMP-REAL-001 artifact, whose receipt is the
    # one a forger would imitate.
    assert run_verify_cycle(
        str(ROOT / "skills" / "cycles" / "IMP-REAL-001.json"),
        out=lambda *a: None) == 3


@pytest.mark.parametrize("mutate", [
    lambda d: d.update(original_verdict_hash="b" * 64),
    lambda d: d.update(original_verdict_hash_reproducible=True),
    lambda d: d.update(original_verdict_hash_reproducible="false"),
    lambda d: d.update(reconstructed_fields=[]),
    lambda d: d.update(reconstructed_fields=["x", "x"]),
    lambda d: d.update(reconstructed_fields="verdict.decided_at"),
    lambda d: d.update(reconstructed_at="not-a-time"),
    lambda d: d.update(reconstructed_at=T0),  # not after receipt
    lambda d: d.update(note=""),
    lambda d: d.update(extra_field="surprise"),
    lambda d: d.pop("note"),
])
def test_invalid_reconstruction_declaration_fails(applied_cycle,
                                                  mutate):
    registry, artifact = _forged_artifact(applied_cycle)
    declaration = _valid_declaration()
    mutate(declaration)
    artifact["reconstruction"] = declaration
    assert verify_cycle_artifact(artifact, registry)["status"] == \
        "FAIL"


def test_genuine_legacy_artifact_exits_three(tmp_path):
    # IMP-REAL-001 contents with the binding honestly repaired
    # (receipt commits to the committed verdict, no reconstruction
    # block, approval time present) recomputes cleanly, but its
    # approval is a legacy boolean attestation: PASS-LEGACY,
    # exit 3, never plain PASS exit 0 (M5).
    artifact = load_cycle_artifact(
        ROOT / "skills" / "cycles" / "IMP-REAL-001.json")
    del artifact["reconstruction"]
    artifact["approval"]["approved_at"] = \
        "2026-12-29T06:19:10+00:00"
    from evidence_runtime.schema import Check, Outcome, Verdict
    verdict = Verdict(
        outcome=Outcome(artifact["verdict"]["outcome"]),
        claim_id=artifact["verdict"]["claim_id"],
        claim_hash=artifact["verdict"]["claim_hash"],
        checks=[Check(c["name"], c["status"], c["detail"])
                for c in artifact["verdict"]["checks"]],
        evidence_refs=artifact["verdict"]["evidence_refs"],
        rationale=artifact["verdict"]["rationale"],
        decided_at=artifact["verdict"]["decided_at"])
    receipt = Receipt(
        seq=1, claim_id="IMP-REAL-001", outcome="ACCEPTED",
        verdict_hash=verdict.reproducibility_hash(),
        prev_hash="0" * 64,
        recorded_at=artifact["receipt"]["recorded_at"])
    receipt.hash = receipt.compute_hash()
    artifact["receipt"] = receipt.to_dict()
    path = tmp_path / "IMP-REAL-001.json"
    path.write_text(json.dumps(artifact), encoding="utf-8")
    lines = []
    assert run_verify_cycle(str(path), out=lines.append) == 3
    assert any("PASS-LEGACY" in line for line in lines)


# --- L1: artifact shape checks ---

@pytest.mark.parametrize("mutate", [
    lambda a: a.update(version=True),
    lambda a: a.update(version="1"),
    lambda a: a.update(surprise_field={}),
    lambda a: a["proposal"].update(created_at="garbage"),
    lambda a: a["verdict"].update(decided_at="2026-12-29"),
    lambda a: a["receipt"].update(recorded_at=None),
    lambda a: a["approval"].update(approved_at=None),
    lambda a: a["approval"].update(approved_at="soon"),
    lambda a: a["receipt"].update(seq=0),
    lambda a: a["receipt"].update(seq=True),
    lambda a: a["receipt"].update(seq=1.0),
    lambda a: a["receipt"].update(prev_hash="genesis"),
])
def test_artifact_shape_violations_fail(applied_cycle, mutate):
    registry, _, _, _, path = applied_cycle
    artifact = load_cycle_artifact(path)
    mutate(artifact)
    # Receipt mutations break its hash too; shape must fail in its
    # own right, and nothing here may reach PASS/gap.
    assert verify_cycle_artifact(artifact, registry)["status"] == \
        "FAIL"


def test_receipt_shape_check_names_the_problem(applied_cycle):
    registry, _, _, _, path = applied_cycle
    artifact = load_cycle_artifact(path)
    artifact["receipt"]["seq"] = 0
    receipt = Receipt(
        seq=0, claim_id=artifact["receipt"]["claim_id"],
        outcome="ACCEPTED",
        verdict_hash=artifact["receipt"]["verdict_hash"],
        prev_hash=artifact["receipt"]["prev_hash"],
        recorded_at=artifact["receipt"]["recorded_at"])
    receipt.hash = receipt.compute_hash()
    artifact["receipt"] = receipt.to_dict()
    result = verify_cycle_artifact(artifact, registry)
    failed = {c["name"] for c in result["checks"]
              if c["status"] == "fail"}
    assert result["status"] == "FAIL"
    assert failed == {"receipt:shape"}


# --- M2: no applied cycle without its artifact ---

def _fresh_proposal(registry, pid="IMP-T02"):
    entry = registry.get("demo-claims")
    proposal = SkillPatchProposal(
        id=pid, skill_name=entry.name, base_version=entry.version,
        base_sha256=entry.sha256, proposed_content=_DEMO_PROPOSED,
        rationale="add eval rule", diff_summary="add eval rule",
        created_at=T0)
    TrustedEvalRunner(registry).evaluate_proposal(
        proposal, evidence_id=f"eval:{pid}", captured_at=T0)
    verdict = evaluate_proposal(registry, proposal, decided_at=T0)
    return proposal, verdict


def _snapshot(registry, ledger):
    entry = registry.get("demo-claims")
    return {
        "skill": registry.skill_bytes(entry),
        "registry_file": registry.registry_path.read_bytes(),
        "version": entry.version, "sha256": entry.sha256,
        "receipts": list(ledger.receipts),
    }


def _assert_unchanged(registry, ledger, snap):
    now = _snapshot(registry, ledger)
    assert now == snap
    assert not registry.verify()


@pytest.fixture()
def fresh_registry(tmp_path):
    return _demo_registry(tmp_path / "skills")


def test_unsafe_id_refused_before_apply(fresh_registry):
    registry = fresh_registry
    ledger = ReceiptLedger()
    proposal, verdict = _fresh_proposal(registry, pid="../escape")
    snap = _snapshot(registry, ledger)
    with pytest.raises(ValueError):
        apply_and_record_cycle(
            registry, proposal, verdict, ledger,
            human_approved=True, approved_by="op", approved_at=T0,
            recorded_at=T0)
    _assert_unchanged(registry, ledger, snap)


def test_cycles_symlink_refused_before_apply(fresh_registry,
                                             tmp_path):
    registry = fresh_registry
    outside = tmp_path / "outside"
    outside.mkdir()
    (registry.root / "cycles").symlink_to(outside,
                                          target_is_directory=True)
    ledger = ReceiptLedger()
    proposal, verdict = _fresh_proposal(registry)
    snap = _snapshot(registry, ledger)
    with pytest.raises(ValueError):
        apply_and_record_cycle(
            registry, proposal, verdict, ledger,
            human_approved=True, approved_by="op", approved_at=T0,
            recorded_at=T0)
    _assert_unchanged(registry, ledger, snap)
    assert list(outside.iterdir()) == []


def test_artifact_target_symlink_and_existing_refused(
        fresh_registry, tmp_path):
    registry = fresh_registry
    cycles = registry.root / "cycles"
    cycles.mkdir()
    victim = tmp_path / "victim.json"
    victim.write_text("do not touch", encoding="utf-8")
    (cycles / "IMP-T02.json").symlink_to(victim)
    ledger = ReceiptLedger()
    proposal, verdict = _fresh_proposal(registry)
    snap = _snapshot(registry, ledger)
    with pytest.raises(ValueError):
        apply_and_record_cycle(
            registry, proposal, verdict, ledger,
            human_approved=True, approved_by="op", approved_at=T0,
            recorded_at=T0)
    _assert_unchanged(registry, ledger, snap)
    assert victim.read_text(encoding="utf-8") == "do not touch"

    # Pre-existing artifact: never silently overwritten.
    (cycles / "IMP-T02.json").unlink()
    (cycles / "IMP-T02.json").write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError):
        apply_and_record_cycle(
            registry, proposal, verdict, ledger,
            human_approved=True, approved_by="op", approved_at=T0,
            recorded_at=T0)
    _assert_unchanged(registry, ledger, snap)
    assert (cycles / "IMP-T02.json").read_text(
        encoding="utf-8") == "{}"


def test_artifact_write_failure_rolls_back_apply(fresh_registry,
                                                 monkeypatch):
    registry = fresh_registry
    ledger = ReceiptLedger()
    proposal, verdict = _fresh_proposal(registry)
    snap = _snapshot(registry, ledger)
    real_write = cycle_mod._atomic_write

    def failing_write(path, data):
        if path.parent.name == "cycles":
            raise OSError("injected artifact write failure")
        return real_write(path, data)

    monkeypatch.setattr(cycle_mod, "_atomic_write", failing_write)
    with pytest.raises(OSError):
        apply_and_record_cycle(
            registry, proposal, verdict, ledger,
            human_approved=True, approved_by="op", approved_at=T0,
            recorded_at=T0)
    monkeypatch.undo()
    _assert_unchanged(registry, ledger, snap)
    assert not (registry.root / "cycles" / "IMP-T02.json").exists()
    # And the same proposal still applies cleanly afterwards:
    # rollback left no drift behind.
    receipt, path = apply_and_record_cycle(
        registry, proposal, verdict, ledger, human_approved=True,
        approved_by="op", approved_at=T0, recorded_at=T0)
    assert path.exists() and len(ledger.receipts) == 1


# --- audit 9f1d3d7 M4/M5: unverified approval, legacy labelling ---

def test_m4_signed_approval_without_registry_is_unverified(
        applied_cycle):
    registry, _, _, _, path = applied_cycle
    artifact = load_cycle_artifact(path)
    # Legacy boolean approval is labelled as such.
    assert artifact["approval"]["approval_kind"] == \
        "legacy-attestation"
    result = verify_cycle_artifact(artifact, registry)
    assert result["status"] == "PASS-LEGACY"
    detail = next(c["detail"] for c in result["checks"]
                  if c["name"] == "approval:recorded")
    assert "legacy-attestation" in detail
    # Garbage signed approval, no registry: UNVERIFIED, never a
    # PASS-family status (the audit M4 forgery).
    artifact["approval"]["approval_kind"] = "identity-signed"
    artifact["approval"]["approval_anchoring"] = \
        "identity-unanchored"
    artifact["approval"]["signed_approval"] = {
        "identity_id": "mallory", "fingerprint": "a" * 64,
        "context": "super-zyel/skill-apply-approval/v1",
        "fields": {"proposal_id": "IMP-T01",
                   "proposed_sha256":
                       artifact["proposal"]["proposed_sha256"]},
        "nonce": "n", "timestamp": T0, "signature": "00" * 64}
    artifact["approval"]["approver_fingerprint"] = "a" * 64
    result = verify_cycle_artifact(artifact, registry)
    assert result["status"] == "UNVERIFIED"
    check = next(c for c in result["checks"]
                 if c["name"] == "approval:signature")
    assert check["status"] == "unverified"
    # With a registry supplied the same garbage FAILs outright.
    from evidence_runtime.identity import IdentityRegistry
    result = verify_cycle_artifact(
        artifact, registry, identity_registry=IdentityRegistry())
    assert result["status"] == "FAIL"
