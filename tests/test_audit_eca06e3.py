"""Audit eca06e3 (PASS WITH WARNINGS) regressions: N1/N2 + M5/N3/N4.

N1: genesis pinning was available but never required, so an
unpinned substituted registry yielded plain "identity" provenance.
Now anchoring is always labelled (identity-anchored vs
identity-unanchored), signed apply refuses unpinned registries
unless explicitly accepted, and verify earns PASS-UNANCHORED /
PASS-LEGACY instead of plain PASS.

N2: a granted verdict_sign holder could mint a hand-made ACCEPTED
verdict into an identity ledger; the gate HMAC was never checked
on the identity path. Now identity-only verdicts are refused by
default and recorded only under an explicit signer-minted label.

M5/N6: legacy boolean approval is labelled in the cycle status
itself (PASS-LEGACY), not just in check detail.
N3: verify-bundle --previous parses strictly (duplicate keys /
absurd nesting FAIL, never last-wins PASS or a crash).
N4: create_checkpoint refuses to mint a checkpoint its own
verifier FAILs.
"""
from __future__ import annotations

import copy
import json
from datetime import datetime, timedelta, timezone

import pytest

from evidence_runtime.checkpoint import (
    build_bundle, create_checkpoint, export_bundle, load_checkpoint,
    verify_bundle)
from evidence_runtime.cli import run_verify_bundle, run_verify_cycle
from evidence_runtime.cycle import (
    apply_and_record_cycle, load_cycle_artifact,
    verify_cycle_artifact)
from evidence_runtime.gate import evaluate
from evidence_runtime.identity import (
    IdentityRegistry, KeyPair, make_skill_approval,
    sign_verdict_identity)
from evidence_runtime.ledger import ReceiptLedger
from evidence_runtime.schema import (
    Action, Check, Claim, EvidenceRef, GENESIS, Outcome, Verdict,
    canonical, sha256_hex)

BASE = datetime.now(timezone.utc) - timedelta(hours=1)


def ts(**kw) -> str:
    return (BASE + timedelta(**kw)).isoformat()


def now_ts() -> str:
    return datetime.now(timezone.utc).isoformat()


def make_registry(path=None):
    """Genesis human + granted agent (verdict_sign)."""
    registry = IdentityRegistry(path)
    human, agent = KeyPair.generate(), KeyPair.generate()
    registry.register("zyel", human, role="human", scopes=[],
                      timestamp=ts(), genesis=True)
    registry.register("agent-1", agent, role="agent", scopes=[],
                      timestamp=ts(seconds=1))
    registry.grant("zyel", human, "agent-1", ["verdict_sign"],
                   role="agent", timestamp=ts(seconds=2))
    return registry, human, agent


def gate_verdict():
    commit = b"9f2c4a1b8e7d6c5a4b3a291807f6e5d4c3b2a190"
    ref = EvidenceRef.from_bytes(
        id="gh:commit", kind="commit", source="github:example",
        data=commit, captured_at=ts())
    claim = Claim(
        id="CLM-N1", action=Action(id="ACT-1", actor="agent-1",
                                   kind="code_change"),
        claim_type="shipped", statement="shipped it",
        required_evidence=("commit",), evidence=[ref],
        created_at=ts())
    verdict = evaluate(claim, evidence_data={"gh:commit": commit},
                       decided_at=ts())
    assert verdict.outcome is Outcome.ACCEPTED
    return verdict


def hand_made_verdict():
    """The N2 trigger: ACCEPTED, plausible checks, gate never ran."""
    return Verdict(
        outcome=Outcome.ACCEPTED, claim_id="CLM-FORGED",
        claim_hash="a" * 64,
        checks=[Check("evidence:commit", "pass", "trust me")],
        evidence_refs=[], rationale="hand-made", decided_at=ts())


# --- N2: signer-minted verdicts ------------------------------------

def test_n2_hand_made_verdict_refused_by_default_nonce_not_burned():
    registry, _human, agent = make_registry()
    verdict = hand_made_verdict()
    sign_verdict_identity(verdict, agent, "agent-1",
                          timestamp=now_ts())
    ledger = ReceiptLedger(identity_registry=registry)
    with pytest.raises(ValueError, match="signer-minted"):
        ledger.append(verdict, signer_keypair=agent)
    assert ledger.receipts == []
    # Refusal did not burn the nonce: the explicit opt-in ledger
    # records the same signed verdict, labelled signer-minted.
    minted = ReceiptLedger(identity_registry=registry,
                           allow_signer_minted=True)
    minted.append(verdict, signer_keypair=agent)
    assert minted.receipt_provenance(1) == \
        "signer-minted-unanchored"
    # Replay is still refused (nonce consumed on acceptance).
    with pytest.raises(ValueError, match="nonce"):
        minted.append(verdict, signer_keypair=agent)


def test_n2_hmac_stripped_genuine_verdict_is_signer_minted():
    registry, human, agent = make_registry()
    verdict = gate_verdict()
    sign_verdict_identity(verdict, agent, "agent-1",
                          timestamp=now_ts())
    verdict.signature = ""  # strip gate production proof
    with pytest.raises(ValueError, match="signer-minted"):
        ReceiptLedger(identity_registry=registry).append(
            verdict, signer_keypair=agent)
    ledger = ReceiptLedger(
        identity_registry=registry, allow_signer_minted=True,
        expected_genesis_fingerprint=human.fingerprint)
    ledger.append(verdict, signer_keypair=agent)
    assert ledger.receipt_provenance(1) == "signer-minted-anchored"


def test_n2_gate_plus_identity_is_identity_grade():
    registry, human, agent = make_registry()
    verdict = gate_verdict()
    sign_verdict_identity(verdict, agent, "agent-1",
                          timestamp=now_ts())
    ledger = ReceiptLedger(
        identity_registry=registry,
        expected_genesis_fingerprint=human.fingerprint)
    ledger.append(verdict, signer_keypair=agent)
    assert ledger.receipt_provenance(1) == "identity-anchored"
    assert ledger.identity_anchored() is True


def test_n2_signer_minted_opt_in_needs_registry_and_bool():
    with pytest.raises(ValueError, match="without an identity"):
        ReceiptLedger(allow_signer_minted=True)
    registry, _h, _a = make_registry()
    with pytest.raises(ValueError, match="must be a bool"):
        ReceiptLedger(identity_registry=registry,
                      allow_signer_minted="yes")


# --- N1: anchoring labels -------------------------------------------

def test_n1_substituted_registry_unpinned_is_labelled_unanchored():
    # Attacker mints their own registry, genesis "zyel", all scopes.
    attacker_reg = IdentityRegistry()
    attacker = KeyPair.generate()
    attacker_reg.register("zyel", attacker, role="human", scopes=[],
                          timestamp=ts(), genesis=True)
    verdict = gate_verdict()
    sign_verdict_identity(verdict, attacker, "zyel",
                          timestamp=now_ts())
    ledger = ReceiptLedger(identity_registry=attacker_reg)
    ledger.append(verdict, signer_keypair=attacker)
    # Recorded, but never plain "identity": unanchored, stated.
    assert ledger.receipt_provenance(1) == "identity-unanchored"
    assert ledger.identity_anchored() is False
    # Strict consumers refuse it outright.
    verdict2 = gate_verdict()
    sign_verdict_identity(verdict2, attacker, "zyel",
                          timestamp=now_ts())
    strict = ReceiptLedger(identity_registry=attacker_reg,
                           require_anchored_identity=True)
    with pytest.raises(ValueError, match="anchored"):
        strict.append(verdict2, signer_keypair=attacker)
    # Pinning the real genesis refuses the substituted registry.
    _real_reg, real_human, _agent = make_registry()
    with pytest.raises(ValueError, match="genesis fingerprint"):
        ReceiptLedger(
            identity_registry=attacker_reg,
            expected_genesis_fingerprint=real_human.fingerprint)


def test_n1_pin_variants_count_as_anchored(tmp_path):
    path = tmp_path / "identities.jsonl"
    registry, human, agent = make_registry(path)
    anchor = registry.anchor()
    # Constructor pin counts even when the ledger adds none.
    pinned = IdentityRegistry(
        path, expected_genesis_fingerprint=human.fingerprint)
    assert pinned.anchored() is True
    assert pinned.anchoring_label() == "identity-anchored"
    # Prefix-anchor pin counts; empty-prefix anchor anchors nothing.
    assert registry.anchored(expected_anchor=anchor) is True
    assert registry.anchored(
        expected_anchor=(0, GENESIS)) is False
    assert registry.anchored() is False
    # Ledger-level anchor pin earns the anchored label.
    verdict = gate_verdict()
    sign_verdict_identity(verdict, agent, "agent-1",
                          timestamp=now_ts())
    ledger = ReceiptLedger(identity_registry=registry,
                           expected_registry_anchor=anchor)
    ledger.append(verdict, signer_keypair=agent)
    assert ledger.receipt_provenance(1) == "identity-anchored"


# --- N1/M5: cycle apply + verify ------------------------------------

def make_signed_cycle(tmp_path):
    from evidence_runtime.cli import _DEMO_PROPOSED, _demo_registry
    from evidence_runtime.eval_runner import TrustedEvalRunner
    from evidence_runtime.self_improve import (
        SkillPatchProposal, evaluate_proposal)
    registry = _demo_registry(tmp_path / "skills")
    entry = registry.get("demo-claims")
    identities, human, agent = make_registry(
        tmp_path / "identities.jsonl")
    identities.delegate(
        "del-1", "zyel", human, "agent-1", ["skill_apply"],
        expires_at=ts(hours=2), max_uses=1, timestamp=ts(seconds=3))
    proposal = SkillPatchProposal(
        id="IMP-N1", skill_name=entry.name,
        base_version=entry.version, base_sha256=entry.sha256,
        proposed_content=_DEMO_PROPOSED, rationale="n1",
        created_at=ts())
    TrustedEvalRunner(registry).evaluate_proposal(
        proposal, evidence_id="eval:IMP-N1", captured_at=ts())
    verdict = evaluate_proposal(registry, proposal, decided_at=ts())
    approval = make_skill_approval(
        agent, "agent-1", proposal.id,
        sha256_hex(proposal.proposed_content),
        timestamp=now_ts())
    return registry, identities, human, agent, proposal, verdict, \
        approval


def test_n1_signed_apply_refuses_unpinned_registry(tmp_path):
    registry, identities, human, agent, proposal, verdict, \
        approval = make_signed_cycle(tmp_path)
    with pytest.raises(ValueError, match="unpinned"):
        apply_and_record_cycle(
            registry, proposal, verdict, ReceiptLedger(),
            signed_approval=approval, identity_registry=identities,
            approver_keypair=agent)
    assert registry.get("demo-claims").version == "0.1.0"
    # Nonce not burned by the refusal: pinned apply succeeds.
    _receipt, path = apply_and_record_cycle(
        registry, proposal, verdict, ReceiptLedger(),
        signed_approval=approval, identity_registry=identities,
        approver_keypair=agent,
        expected_genesis_fingerprint=human.fingerprint)
    artifact = load_cycle_artifact(path)
    assert artifact["approval"]["approval_anchoring"] == \
        "identity-anchored"
    result = verify_cycle_artifact(
        artifact, registry, identity_registry=identities,
        expected_genesis_fingerprint=human.fingerprint)
    assert result["status"] == "PASS"
    assert result["approval_anchoring"] == "identity-anchored"
    # Same artifact, unpinned verifier registry: PASS-UNANCHORED.
    result = verify_cycle_artifact(
        artifact, registry, identity_registry=identities)
    assert result["status"] == "PASS-UNANCHORED"
    assert result["approval_anchoring"] == "identity-unanchored"
    check = next(c for c in result["checks"]
                 if c["name"] == "approval:anchoring")
    assert check["status"] == "unanchored"


def test_n1_accept_unanchored_opt_in_is_labelled(tmp_path):
    registry, identities, human, agent, proposal, verdict, \
        approval = make_signed_cycle(tmp_path)
    _receipt, path = apply_and_record_cycle(
        registry, proposal, verdict, ReceiptLedger(),
        signed_approval=approval, identity_registry=identities,
        approver_keypair=agent, accept_unanchored_identity=True)
    artifact = load_cycle_artifact(path)
    assert artifact["approval"]["approval_anchoring"] == \
        "identity-unanchored"
    result = verify_cycle_artifact(
        artifact, registry, identity_registry=identities)
    assert result["status"] == "PASS-UNANCHORED"
    # A verifier who pins independently earns plain PASS: anchoring
    # is verifier-side trust, the artifact label is apply-time.
    result = verify_cycle_artifact(
        artifact, registry, identity_registry=identities,
        expected_genesis_fingerprint=human.fingerprint)
    assert result["status"] == "PASS"


def test_m5_legacy_approval_status_and_inconsistent_labels(tmp_path):
    registry, identities, human, agent, proposal, verdict, \
        approval = make_signed_cycle(tmp_path)
    _receipt, path = apply_and_record_cycle(
        registry, proposal, verdict, ReceiptLedger(),
        human_approved=True, approved_by="operator",
        approved_at=ts(), recorded_at=ts())
    artifact = load_cycle_artifact(path)
    assert artifact["approval"]["approval_anchoring"] == \
        "legacy-attestation"
    result = verify_cycle_artifact(artifact, registry)
    assert result["status"] == "PASS-LEGACY"
    # Legacy artifact claiming identity anchoring: FAIL.
    forged = copy.deepcopy(artifact)
    forged["approval"]["approval_anchoring"] = "identity-anchored"
    assert verify_cycle_artifact(forged, registry)["status"] == \
        "FAIL"
    # Unknown anchoring label: FAIL.
    forged = copy.deepcopy(artifact)
    forged["approval"]["approval_anchoring"] = "super-trusted"
    assert verify_cycle_artifact(forged, registry)["status"] == \
        "FAIL"


def test_verify_cycle_exit_mapping_unanchored_and_legacy(
        monkeypatch, tmp_path):
    import evidence_runtime.cli as cli
    artifact_path = tmp_path / "a.json"
    artifact_path.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(cli, "load_cycle_artifact",
                        lambda path: {"proposal": {"id": "IMP-X"}})
    monkeypatch.setattr(cli, "SkillRegistry", lambda root: None)
    for status, code in (("PASS", 0), ("PASS-UNANCHORED", 3),
                         ("PASS-LEGACY", 3),
                         ("PASS_WITH_RECONSTRUCTION_GAP", 3),
                         ("UNVERIFIED", 4), ("FAIL", 1)):
        monkeypatch.setattr(
            cli, "verify_cycle_artifact",
            lambda *a, _s=status, **k: {
                "status": _s, "checks": []})
        assert run_verify_cycle(
            str(artifact_path), out=lambda *a: None) == code


# --- N3/N4: checkpoint ----------------------------------------------

def demo_records(store, notes):
    out, prev = [], GENESIS
    for i, note in enumerate(notes, start=1):
        rec = {"seq": i, "store": store, "note": note,
               "recorded_at": ts(), "prev_hash": prev}
        rec["hash"] = sha256_hex(canonical(rec))
        out.append(rec)
        prev = rec["hash"]
    return out


def test_n4_create_checkpoint_refuses_self_inconsistent():
    stores = {"receipts": demo_records("receipts", ["a", "b"])}
    operator = KeyPair.generate()
    # Absurd future timestamp: verifier FAILs, so creation refuses.
    with pytest.raises(ValueError, match="own verifier FAILs"):
        create_checkpoint(
            stores, seq=1, signer_keypair=operator,
            signer_id="operator",
            created_at=(BASE + timedelta(days=365)).isoformat())
    # Absurd gap past predecessor.
    cp1 = create_checkpoint(
        stores, seq=1, signer_keypair=operator,
        signer_id="operator", created_at=ts())
    grown = {"receipts": demo_records("receipts", ["a", "b", "c"])}
    with pytest.raises(ValueError, match="own verifier FAILs"):
        create_checkpoint(
            grown, seq=2, prev_checkpoint=cp1,
            signer_keypair=operator, signer_id="operator",
            created_at=(BASE + timedelta(days=3651)).isoformat())
    # signer_id without a keypair is not silently dropped.
    with pytest.raises(ValueError, match="without a signer"):
        create_checkpoint(stores, seq=1, signer_id="operator",
                          created_at=ts())
    # Sane creation still works and verifies anchored.
    cp2 = create_checkpoint(
        grown, seq=2, prev_checkpoint=cp1,
        signer_keypair=operator, signer_id="operator",
        created_at=ts())
    result = verify_bundle(
        build_bundle(cp2, grown, previous_checkpoint=cp1),
        expected_fingerprint=operator.fingerprint,
        previous_checkpoint=cp1, require_signed=True)
    assert result["status"] == "PASS"


def test_n3_previous_checkpoint_strict_parse(tmp_path):
    stores = {"receipts": demo_records("receipts", ["a"])}
    operator = KeyPair.generate()
    cp1 = create_checkpoint(
        stores, seq=1, signer_keypair=operator,
        signer_id="operator", created_at=ts())
    grown = {"receipts": demo_records("receipts", ["a", "b"])}
    cp2 = create_checkpoint(
        grown, seq=2, prev_checkpoint=cp1,
        signer_keypair=operator, signer_id="operator",
        created_at=ts())
    bundle_path = export_bundle(
        build_bundle(cp2, grown, previous_checkpoint=cp1),
        tmp_path / "bundle.json")
    prev_path = tmp_path / "prev.json"
    prev_path.write_text(json.dumps(cp1), encoding="utf-8")
    assert load_checkpoint(prev_path)["hash"] == cp1["hash"]
    assert run_verify_bundle(
        str(bundle_path), out=lambda *a: None,
        fingerprint=operator.fingerprint, require_signed=True,
        previous_path=str(prev_path)) == 0
    # Duplicate keys: last-wins would PASS, strict parse FAILs.
    text = json.dumps(cp1)
    dup_path = tmp_path / "prev-dup.json"
    dup_path.write_text('{"seq": 999, ' + text[1:], encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate"):
        load_checkpoint(dup_path)
    assert run_verify_bundle(
        str(bundle_path), out=lambda *a: None,
        fingerprint=operator.fingerprint, require_signed=True,
        previous_path=str(dup_path)) == 1
    # Absurd nesting: FAIL exit 1, never a RecursionError crash.
    deep_path = tmp_path / "prev-deep.json"
    deep_path.write_text("[" * 20000 + "]" * 20000, encoding="utf-8")
    with pytest.raises(ValueError):
        load_checkpoint(deep_path)
    assert run_verify_bundle(
        str(bundle_path), out=lambda *a: None,
        previous_path=str(deep_path)) == 1


def test_n1_checkpoint_signing_refuses_unpinned_registry():
    registry, human, _agent = make_registry()
    stores = {"receipts": demo_records("receipts", ["a"])}
    # Genesis human holds checkpoint_sign, but the registry is
    # unpinned: its grants are asserted by the file writer.
    with pytest.raises(ValueError, match="unpinned"):
        create_checkpoint(
            stores, seq=1, signer_keypair=human, signer_id="zyel",
            identity_registry=registry, created_at=ts())
    cp = create_checkpoint(
        stores, seq=1, signer_keypair=human, signer_id="zyel",
        identity_registry=registry,
        accept_unanchored_identity=True, created_at=ts())
    # Opt-in creation still earns no verifier anchoring by itself.
    result = verify_bundle(build_bundle(cp, stores),
                           require_signed=True)
    assert result["status"] == "PASS-UNANCHORED"
    cp = create_checkpoint(
        stores, seq=1, signer_keypair=human, signer_id="zyel",
        identity_registry=registry,
        expected_genesis_fingerprint=human.fingerprint,
        created_at=ts())
    assert cp["signer"]["identity_id"] == "zyel"
