"""Phase 2 cryptographic identity: Ed25519, lifecycle, delegation,
replay protection, and the two integration points (signed skill
approval, identity-signed verdicts in the ledger)."""
from __future__ import annotations

import json
import os
import stat
from datetime import datetime, timedelta, timezone

import pytest

from evidence_runtime.cycle import (apply_and_record_cycle,
                                    load_cycle_artifact,
                                    verify_cycle_artifact)
from evidence_runtime.identity import (
    CTX_APPROVAL, CTX_GRANT, CTX_REGISTER, CTX_VERDICT,
    IdentityRegistry,
    KeyPair, ed25519_public_key, ed25519_sign, ed25519_verify,
    fingerprint, make_skill_approval, make_signed_payload,
    sign_verdict_identity)
from evidence_runtime.ledger import ReceiptLedger
from evidence_runtime.schema import (Action, Check, Claim, EvidenceRef,
                                     Outcome, Verdict, canonical,
                                     sha256_hex)
from evidence_runtime.gate import evaluate

NOW = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)


def ts(**kw) -> str:
    return (NOW + timedelta(**kw)).isoformat()


# --- Ed25519: RFC 8032 vectors -------------------------------------

RFC_VECTORS = [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
     "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
     "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
     "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
     "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
     "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
     "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
]


@pytest.mark.parametrize("seed,public,message,signature", RFC_VECTORS)
def test_rfc8032_vectors(seed, public, message, signature):
    seed_b, msg_b = bytes.fromhex(seed), bytes.fromhex(message)
    assert ed25519_public_key(seed_b).hex() == public
    assert ed25519_sign(seed_b, msg_b).hex() == signature
    assert ed25519_verify(bytes.fromhex(public), msg_b,
                          bytes.fromhex(signature))


def test_verify_fails_closed_on_garbage():
    kp = KeyPair.generate()
    sig = kp.sign(b"hello")
    assert ed25519_verify(kp.public_key, b"hello", sig)
    assert not ed25519_verify(kp.public_key, b"hellp", sig)
    assert not ed25519_verify(kp.public_key, b"hello", sig[:-1])
    assert not ed25519_verify(kp.public_key, b"hello", b"\x00" * 64)
    assert not ed25519_verify(b"\x00" * 32, b"hello", sig)
    assert not ed25519_verify("nope", b"hello", sig)
    assert not ed25519_verify(kp.public_key, "hello", sig)
    assert not ed25519_verify(kp.public_key, b"hello", None)
    # S out of range (malleability) refused.
    forged = sig[:32] + (2 ** 253).to_bytes(32, "little")
    assert not ed25519_verify(kp.public_key, b"hello", forged)


def test_keypair_repr_never_leaks_seed():
    kp = KeyPair.from_seed(b"\x01" * 32)
    assert "0101" not in repr(kp)
    assert kp.fingerprint == fingerprint(kp.public_key)


def test_private_key_file_permissions_and_symlink(tmp_path):
    kp = KeyPair.generate()
    path = kp.save_private(tmp_path / "human.key")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert KeyPair.load_private(path).fingerprint == kp.fingerprint
    with pytest.raises(ValueError):
        kp.save_private(path)  # never overwrite
    os.chmod(path, 0o644)
    with pytest.raises(ValueError):
        KeyPair.load_private(path)  # too open
    os.chmod(path, 0o600)
    link = tmp_path / "link.key"
    link.symlink_to(path)
    with pytest.raises(ValueError):
        KeyPair.load_private(link)
    with pytest.raises(ValueError):
        KeyPair.generate().save_private(link)


# --- registry fixtures ----------------------------------------------

_KEYS = {}


@pytest.fixture()
def reg():
    registry = IdentityRegistry()
    human, agent = KeyPair.generate(), KeyPair.generate()
    # Genesis is the trust anchor; everyone else starts
    # unprivileged and receives authority only via admin grants.
    registry.register("zyel", human, role="human",
                      scopes=["skill_apply", "verdict_sign",
                              "identity_admin"],
                      timestamp=ts(), genesis=True)
    registry.register("agent-1", agent, role="agent",
                      scopes=["verdict_sign"], timestamp=ts())
    registry.grant("zyel", human, "agent-1", ["verdict_sign"],
                   role="agent", timestamp=ts())
    _KEYS[human.fingerprint] = human
    _KEYS[agent.fingerprint] = agent
    return registry, human, agent


def approval(keypair, identity_id, pid="IMP-1", digest="a" * 64,
             **kw):
    _KEYS[keypair.fingerprint] = keypair
    kw.setdefault("timestamp", ts(seconds=10))
    return make_skill_approval(keypair, identity_id, pid, digest, **kw)


def verify(reg, signed, **kw):
    kw.setdefault("expected_context", CTX_APPROVAL)
    kw.setdefault("scope", "skill_apply")
    kw.setdefault("now", ts(seconds=10))
    if kw.get("consume_nonce") and "nonce_signer_keypair" not in kw:
        kw["nonce_signer_keypair"] = _KEYS[signed["fingerprint"]]
    return reg.verify_signed_payload(signed, **kw)


def test_register_and_direct_signed_approval(reg):
    registry, human, _agent = reg
    result = verify(registry, approval(human, "zyel"),
                    consume_nonce=True)
    assert result["identity_id"] == "zyel"
    assert result["delegation_id"] is None
    assert registry.verify_chain()


def test_unregistered_identity_and_wrong_key_refused(reg):
    registry, _human, _agent = reg
    stranger = KeyPair.generate()
    with pytest.raises(ValueError):
        verify(registry, approval(stranger, "mallory"))
    # Registered id, attacker's key: fingerprint not on the identity.
    with pytest.raises(ValueError):
        verify(registry, approval(stranger, "zyel"))


def test_tampered_payload_and_context_confusion_refused(reg):
    registry, human, _agent = reg
    signed = approval(human, "zyel")
    tampered = dict(signed, fields={"proposal_id": "IMP-1",
                                    "proposed_sha256": "b" * 64})
    with pytest.raises(ValueError):
        verify(registry, tampered)
    with pytest.raises(ValueError):
        registry.verify_signed_payload(
            signed, expected_context=CTX_VERDICT, now=ts(seconds=10))
    with pytest.raises(ValueError):
        verify(registry, signed,
               expected_fields={"proposal_id": "IMP-OTHER",
                                "proposed_sha256": "a" * 64})


def test_replay_nonce_refused(reg):
    registry, human, _agent = reg
    signed = approval(human, "zyel", nonce="fixed-nonce")
    verify(registry, signed, consume_nonce=True)
    with pytest.raises(ValueError, match="replay"):
        verify(registry, signed, consume_nonce=True)
    # Same nonce, different payload: still replay.
    other = approval(human, "zyel", pid="IMP-2", nonce="fixed-nonce")
    with pytest.raises(ValueError, match="replay"):
        verify(registry, other, consume_nonce=True)


def test_stale_timestamp_refused(reg):
    registry, human, _agent = reg
    signed = approval(human, "zyel", timestamp=ts())
    with pytest.raises(ValueError, match="stale"):
        verify(registry, signed, now=ts(hours=1))
    # Historical verification is the explicit escape hatch.
    registry.verify_signed_payload(
        signed, expected_context=CTX_APPROVAL, scope="skill_apply",
        historical=True)


def test_expired_identity_cannot_approve():
    registry = IdentityRegistry()
    kp = KeyPair.generate()
    registry.register("temp", kp, role="human",
                      scopes=["skill_apply"], expires_at=ts(hours=1),
                      timestamp=ts(), genesis=True)
    signed = approval(kp, "temp", timestamp=ts(hours=2))
    with pytest.raises(ValueError, match="expired"):
        registry.verify_signed_payload(
            signed, expected_context=CTX_APPROVAL,
            scope="skill_apply", now=ts(hours=2))


def test_rotation_old_key_retired_history_kept(reg):
    registry, human, _agent = reg
    before = approval(human, "zyel", timestamp=ts(seconds=5))
    new_key = KeyPair.generate()
    registry.rotate("zyel", human, new_key, timestamp=ts(seconds=20))
    after = approval(human, "zyel", pid="IMP-2",
                     timestamp=ts(seconds=30))
    with pytest.raises(ValueError, match="rotated-out"):
        verify(registry, after, now=ts(seconds=30))
    # Pre-rotation signature still verifies historically.
    registry.verify_signed_payload(
        before, expected_context=CTX_APPROVAL, scope="skill_apply",
        historical=True)
    # New key works.
    fresh = approval(new_key, "zyel", pid="IMP-3",
                     timestamp=ts(seconds=30))
    verify(registry, fresh, now=ts(seconds=30), consume_nonce=True)
    identity = registry.get("zyel")
    assert [k["status"] for k in identity.keys] == ["rotated",
                                                    "active"]


def test_revocation_self_and_recovery(reg):
    registry, human, agent = reg
    registry.revoke("agent-1", agent, reason="compromised",
                    timestamp=ts(seconds=20))
    signed = approval(agent, "agent-1", timestamp=ts(seconds=30))
    with pytest.raises(ValueError, match="revoked"):
        verify(registry, signed, now=ts(seconds=30))
    # A random third party cannot revoke someone else.
    registry2 = IdentityRegistry()
    victim, attacker = KeyPair.generate(), KeyPair.generate()
    registry2.register("victim", victim, role="human",
                       scopes=["skill_apply"], timestamp=ts(),
                       genesis=True)
    registry2.register("attacker", attacker, role="agent",
                       scopes=[], timestamp=ts())
    with pytest.raises(ValueError, match="recovery"):
        registry2.revoke("victim", attacker, signer_id="attacker",
                         timestamp=ts(seconds=1))
    # Designated recovery identity can.
    registry3 = IdentityRegistry()
    main_key, recovery = KeyPair.generate(), KeyPair.generate()
    registry3.register("recovery", recovery, role="human",
                       scopes=[], timestamp=ts(), genesis=True)
    registry3.register("main", main_key, role="human",
                       scopes=["skill_apply"], recovery_id="recovery",
                       timestamp=ts())
    registry3.revoke("main", recovery, signer_id="recovery",
                     reason="lost", timestamp=ts(seconds=1))
    assert registry3.get("main").status == "revoked"


# --- delegation -------------------------------------------------------

def test_delegation_scope_expiry_and_max_uses(reg):
    registry, human, agent = reg
    registry.delegate("del-1", "zyel", human, "agent-1",
                      ["skill_apply"], expires_at=ts(hours=1),
                      max_uses=1, timestamp=ts())
    signed = approval(agent, "agent-1")
    result = verify(registry, signed, consume_nonce=True)
    assert result["delegation_id"] == "del-1"
    # max_uses exhausted.
    second = approval(agent, "agent-1", pid="IMP-2")
    with pytest.raises(ValueError):
        verify(registry, second, consume_nonce=True)
    # Scope not delegated.
    verdict_signed = make_signed_payload(
        agent, "agent-1", CTX_VERDICT, {"x": 1},
        timestamp=ts(seconds=10))
    with pytest.raises(ValueError):
        registry.verify_signed_payload(
            verdict_signed, expected_context=CTX_VERDICT,
            scope="identity_admin", now=ts(seconds=10))


def test_delegation_expired_refused(reg):
    registry, human, agent = reg
    registry.delegate("del-short", "zyel", human, "agent-1",
                      ["skill_apply"], expires_at=ts(seconds=60),
                      timestamp=ts())
    signed = approval(agent, "agent-1", timestamp=ts(seconds=10))
    with pytest.raises(ValueError):
        registry.verify_signed_payload(
            signed, expected_context=CTX_APPROVAL,
            scope="skill_apply", now=ts(seconds=120),
            window_seconds=3600)


def test_delegation_escalation_and_redelegation_rules(reg):
    registry, human, agent = reg
    # Agent holds only verdict_sign directly; delegating skill_apply
    # it does not hold is escalation.
    other = KeyPair.generate()
    registry.register("agent-2", other, role="agent", scopes=[],
                      timestamp=ts())
    with pytest.raises(ValueError, match="escalation"):
        registry.delegate("del-x", "agent-1", agent, "agent-2",
                          ["skill_apply"], expires_at=ts(hours=1),
                          timestamp=ts())
    # Delegated scope without can_redelegate cannot be passed on.
    registry.delegate("del-1", "zyel", human, "agent-1",
                      ["skill_apply"], expires_at=ts(hours=1),
                      timestamp=ts())
    with pytest.raises(ValueError, match="escalation"):
        registry.delegate("del-2", "agent-1", agent, "agent-2",
                          ["skill_apply"], expires_at=ts(hours=1),
                          timestamp=ts())
    # With can_redelegate it can, within the same scope.
    registry.delegate("del-3", "zyel", human, "agent-1",
                      ["identity_admin"], expires_at=ts(hours=1),
                      can_redelegate=True, timestamp=ts())
    registry.delegate("del-4", "agent-1", agent, "agent-2",
                      ["identity_admin"], expires_at=ts(hours=1),
                      timestamp=ts())
    assert registry.delegation("del-4")["scope"] == ["identity_admin"]


def test_delegation_dies_with_delegator_revocation(reg):
    registry, human, agent = reg
    registry.delegate("del-1", "zyel", human, "agent-1",
                      ["skill_apply"], expires_at=ts(hours=1),
                      timestamp=ts())
    registry.revoke("zyel", human, reason="compromised",
                    timestamp=ts(seconds=20))
    signed = approval(agent, "agent-1", timestamp=ts(seconds=30))
    with pytest.raises(ValueError):
        verify(registry, signed, now=ts(seconds=30))


def test_revoke_delegation(reg):
    registry, human, agent = reg
    registry.delegate("del-1", "zyel", human, "agent-1",
                      ["skill_apply"], expires_at=ts(hours=1),
                      timestamp=ts())
    registry.revoke_delegation("del-1", human, timestamp=ts(seconds=5))
    with pytest.raises(ValueError):
        verify(registry, approval(agent, "agent-1"))


# --- persistence / tamper ---------------------------------------------

def test_persistence_roundtrip_and_tamper(tmp_path):
    path = tmp_path / "identities.jsonl"
    registry = IdentityRegistry(path)
    human = KeyPair.generate()
    registry.register("zyel", human, role="human",
                      scopes=["skill_apply"], timestamp=ts(),
                      genesis=True)
    anchor = registry.anchor()
    reloaded = IdentityRegistry(path)
    assert reloaded.verify_chain(anchor=anchor)
    assert reloaded.get("zyel").fingerprint == human.fingerprint
    # Tamper: rewrite a scope in the file; hash + signature break.
    lines = path.read_text().splitlines()
    event = json.loads(lines[0])
    event["data"]["scopes"] = ["identity_admin"]
    path.write_text(json.dumps(event) + "\n")
    with pytest.raises(ValueError):
        IdentityRegistry(path)
    # Truncation detected against the external anchor.
    registry2 = IdentityRegistry()
    registry2.register("a", KeyPair.generate(), role="agent",
                       scopes=[], timestamp=ts())
    registry2.register("b", KeyPair.generate(), role="agent",
                       scopes=[], timestamp=ts())
    full_anchor = registry2.anchor()
    truncated = IdentityRegistry()
    truncated._events = registry2._events[:1]
    truncated._state = truncated._replay(truncated._events)
    assert not truncated.verify_chain(anchor=full_anchor)


def test_symlinked_store_refused(tmp_path):
    target = tmp_path / "real.jsonl"
    target.write_text("")
    link = tmp_path / "link.jsonl"
    link.symlink_to(target)
    with pytest.raises(ValueError):
        IdentityRegistry(link)


@pytest.mark.parametrize("bad", [
    None, 42, "x", [], {"identity_id": 1},
    {"identity_id": "zyel", "fingerprint": "zz", "context": CTX_APPROVAL,
     "fields": {}, "nonce": "n", "timestamp": ts(), "signature": "00"},
])
def test_type_confusion_fails_closed(reg, bad):
    registry, _human, _agent = reg
    with pytest.raises(ValueError):
        registry.verify_signed_payload(
            bad, expected_context=CTX_APPROVAL, now=ts())


def test_register_type_confusion(reg):
    registry, _human, _agent = reg
    with pytest.raises(ValueError):
        registry.register("new", KeyPair.generate(), role="superuser",
                          scopes=[], timestamp=ts())
    with pytest.raises(ValueError):
        registry.register("new", KeyPair.generate(), role="agent",
                          scopes=["fly"], timestamp=ts())
    with pytest.raises(ValueError):
        registry.register("zyel", KeyPair.generate(), role="agent",
                          scopes=[], timestamp=ts())  # duplicate id
    with pytest.raises(ValueError):
        registry.register("../escape", KeyPair.generate(),
                          role="agent", scopes=[], timestamp=ts())


# --- integration: verdict signing + ledger ----------------------------

def _verdict():
    commit = b"9f2c4a1b8e7d6c5a4b3a291807f6e5d4c3b2a190"
    ref = EvidenceRef.from_bytes(
        id="gh:commit", kind="commit", source="github:example",
        data=commit, captured_at=ts())
    claim = Claim(
        id="CLM-ID-1",
        action=Action(id="ACT-1", actor="agent-1", kind="code_change"),
        claim_type="shipped", statement="shipped it",
        required_evidence=("commit",), evidence=[ref],
        created_at=ts())
    return evaluate(claim, evidence_data={"gh:commit": commit},
                    decided_at=ts())


def test_identity_signed_verdict_in_ledger(reg):
    registry, _human, agent = reg
    verdict = _verdict()
    assert verdict.outcome is Outcome.ACCEPTED
    sign_verdict_identity(
        verdict, agent, "agent-1",
        timestamp=datetime.now(timezone.utc).isoformat())
    # Gate HMAC (gate produced it) + identity signature (granted
    # signer attests it); unpinned registry => identity-unanchored.
    ledger = ReceiptLedger(identity_registry=registry,
                           require_identity_signature=True)
    receipt = ledger.append(verdict, signer_keypair=agent)
    assert receipt.claim_id == "CLM-ID-1"
    assert ledger.receipt_provenance(1) == "identity-unanchored"
    # Replay of the same signed verdict: nonce consumed.
    with pytest.raises(ValueError):
        ledger.append(verdict)


def test_ledger_refuses_forged_identity_signature(reg):
    registry, _human, agent = reg
    verdict = _verdict()
    sign_verdict_identity(
        verdict, agent, "agent-1",
        timestamp=datetime.now(timezone.utc).isoformat())
    verdict.identity_signature = dict(
        verdict.identity_signature, signature="00" * 64)
    ledger = ReceiptLedger(identity_registry=registry)
    with pytest.raises(ValueError):
        ledger.append(verdict, signer_keypair=agent)
    # Identity signature present but no registry: refused, no
    # silent HMAC fallback.
    verdict2 = _verdict()
    sign_verdict_identity(
        verdict2, agent, "agent-1",
        timestamp=datetime.now(timezone.utc).isoformat())
    with pytest.raises(ValueError):
        ReceiptLedger().append(verdict2)
    # Require-identity ledger refuses HMAC-only verdicts.
    with pytest.raises(ValueError):
        ReceiptLedger(identity_registry=registry,
                      require_identity_signature=True).append(_verdict())


# --- integration: signed skill approval + cycle artifact --------------

def test_signed_approval_applies_and_artifact_verifies(tmp_path):
    from evidence_runtime.cli import _DEMO_PROPOSED, _demo_registry
    from evidence_runtime.eval_runner import TrustedEvalRunner
    from evidence_runtime.self_improve import (SkillPatchProposal,
                                               evaluate_proposal)
    registry = _demo_registry(tmp_path / "skills")
    entry = registry.get("demo-claims")
    identities = IdentityRegistry(tmp_path / "identities.jsonl")
    human, agent = KeyPair.generate(), KeyPair.generate()
    identities.register("zyel", human, role="human",
                        scopes=["skill_apply"], timestamp=ts(),
                        genesis=True)
    identities.register("agent-1", agent, role="agent", scopes=[],
                        timestamp=ts())
    identities.delegate(
        "del-1", "zyel", human, "agent-1", ["skill_apply"],
        expires_at=(datetime.now(timezone.utc)
                    + timedelta(hours=1)).isoformat(),
        max_uses=1, timestamp=ts())
    proposal = SkillPatchProposal(
        id="IMP-ID-001", skill_name=entry.name,
        base_version=entry.version, base_sha256=entry.sha256,
        proposed_content=_DEMO_PROPOSED, rationale="signed demo",
        created_at=ts())
    TrustedEvalRunner(registry).evaluate_proposal(
        proposal, evidence_id="eval:IMP-ID-001", captured_at=ts())
    verdict = evaluate_proposal(registry, proposal, decided_at=ts())
    signed = make_skill_approval(
        agent, "agent-1", proposal.id,
        sha256_hex(proposal.proposed_content),
        timestamp=datetime.now(timezone.utc).isoformat())
    _receipt, path = apply_and_record_cycle(
        registry, proposal, verdict, ReceiptLedger(),
        signed_approval=signed, identity_registry=identities,
        approver_keypair=agent,
        expected_genesis_fingerprint=human.fingerprint)
    artifact = load_cycle_artifact(path)
    assert artifact["approval"]["approver_fingerprint"] == \
        agent.fingerprint
    assert artifact["approval"]["approval_anchoring"] == \
        "identity-anchored"
    result = verify_cycle_artifact(
        artifact, registry, identity_registry=identities,
        expected_genesis_fingerprint=human.fingerprint)
    assert result["status"] == "PASS", result["checks"]
    # Tampered approval in the artifact fails verification.
    artifact["approval"]["signed_approval"] = dict(
        signed, signature="00" * 64)
    result = verify_cycle_artifact(artifact, registry,
                                   identity_registry=identities)
    assert result["status"] == "FAIL"


def test_signed_approval_for_other_patch_refused(tmp_path):
    from evidence_runtime.cli import _DEMO_PROPOSED, _demo_registry
    from evidence_runtime.eval_runner import TrustedEvalRunner
    from evidence_runtime.self_improve import (SkillPatchProposal,
                                               evaluate_proposal)
    registry = _demo_registry(tmp_path / "skills")
    entry = registry.get("demo-claims")
    identities = IdentityRegistry()
    human = KeyPair.generate()
    identities.register("zyel", human, role="human",
                        scopes=["skill_apply"], timestamp=ts(),
                        genesis=True)
    proposal = SkillPatchProposal(
        id="IMP-ID-002", skill_name=entry.name,
        base_version=entry.version, base_sha256=entry.sha256,
        proposed_content=_DEMO_PROPOSED, rationale="x",
        created_at=ts())
    TrustedEvalRunner(registry).evaluate_proposal(
        proposal, evidence_id="eval:IMP-ID-002", captured_at=ts())
    verdict = evaluate_proposal(registry, proposal, decided_at=ts())
    # Approval signed for a different content hash.
    signed = make_skill_approval(
        human, "zyel", proposal.id, "f" * 64,
        timestamp=datetime.now(timezone.utc).isoformat())
    with pytest.raises(ValueError):
        apply_and_record_cycle(
            registry, proposal, verdict, ReceiptLedger(),
            signed_approval=signed, identity_registry=identities,
            approver_keypair=human)
    assert registry.get(entry.name).version == "0.1.0"  # not applied


# --- audit 9f1d3d7 regressions: H1/M1/M2/M3/M5/L1/L2 --------------

ALL_SCOPES = ["skill_apply", "plan_claim", "fact_assert",
              "verdict_sign", "identity_admin", "checkpoint_sign"]


def genesis_registry(path=None):
    registry = IdentityRegistry(path)
    human = KeyPair.generate()
    registry.register("zyel", human, role="human", scopes=[],
                      timestamp=ts(), genesis=True)
    return registry, human


def append_event(path, kind, data, signer_id, signer_fp, signature,
                 timestamp, nonce="forged-nonce"):
    lines = [json.loads(line) for line in
             path.read_text().splitlines() if line.strip()]
    seq = len(lines) + 1
    event = {"seq": seq, "id": f"evt-{seq:06d}", "kind": kind,
             "recorded_at": timestamp, "data": data,
             "signer_id": signer_id,
             "signer_fingerprint": signer_fp,
             "signature": signature, "nonce": nonce,
             "signed_at": timestamp,
             "prev_hash": lines[-1]["hash"] if lines else "0" * 64}
    event["hash"] = sha256_hex(canonical(event))
    with path.open("a") as fh:
        fh.write(json.dumps(event, sort_keys=True) + "\n")
    return event


def test_h1_self_registered_scopes_grant_no_authority(reg):
    registry, human, _agent = reg
    attacker = KeyPair.generate()
    identity = registry.register(
        "attacker", attacker, role="agent", scopes=ALL_SCOPES,
        timestamp=ts())
    assert identity.role == "unprivileged"
    assert identity.scopes == ()
    assert identity.asserted_role == "agent"
    assert set(identity.requested_scopes) == set(ALL_SCOPES)
    # No approval, no verdict, no self-grant.
    with pytest.raises(ValueError, match="no 'skill_apply' authority"):
        verify(registry, approval(attacker, "attacker"))
    verdict = _verdict()
    sign_verdict_identity(
        verdict, attacker, "attacker",
        timestamp=datetime.now(timezone.utc).isoformat())
    verdict.signature = ""
    with pytest.raises(ValueError, match="no 'verdict_sign' authority"):
        ReceiptLedger(identity_registry=registry).append(
            verdict, signer_keypair=attacker)
    with pytest.raises(ValueError, match="identity_admin"):
        registry.grant("attacker", attacker, "attacker", ALL_SCOPES,
                       role="human", timestamp=ts())
    # Admin grant works, and revoke_grant takes it back.
    registry.grant("zyel", human, "attacker", ["verdict_sign"],
                   role="agent", timestamp=ts())
    assert registry.get("attacker").scopes == ("verdict_sign",)
    registry.revoke_grant("zyel", human, "attacker",
                          ["verdict_sign"], reset_role=True,
                          timestamp=ts())
    assert registry.get("attacker").scopes == ()
    assert registry.get("attacker").role == "unprivileged"
    # Last identity_admin cannot be revoked.
    with pytest.raises(ValueError, match="last identity_admin"):
        registry.revoke_grant("zyel", human, "zyel",
                              ["identity_admin"], timestamp=ts())


def test_h1_agent_role_skill_apply_needs_human_or_delegation(reg):
    registry, human, agent = reg
    # Granted the scope but role agent: still cannot approve alone.
    registry.grant("zyel", human, "agent-1", ["skill_apply"],
                   timestamp=ts())
    with pytest.raises(ValueError, match="skill_apply"):
        verify(registry, approval(agent, "agent-1"))
    # Explicit delegation from the human root authorizes -- but
    # direct scope is preferred by _authorize, so revoke it first.
    registry.revoke_grant("zyel", human, "agent-1", ["skill_apply"],
                          timestamp=ts())
    registry.delegate("del-human", "zyel", human, "agent-1",
                      ["skill_apply"], expires_at=ts(hours=1),
                      timestamp=ts())
    result = verify(registry, approval(agent, "agent-1"),
                    consume_nonce=True)
    assert result["root_id"] == "zyel"


def test_h1_genesis_only_first_and_casefold_unique(reg):
    registry, _human, _agent = reg
    with pytest.raises(ValueError, match="genesis"):
        registry.register("late", KeyPair.generate(), role="human",
                          scopes=[], timestamp=ts(), genesis=True)
    with pytest.raises(ValueError, match="case-variant"):
        registry.register("ZYEL", KeyPair.generate(), role="agent",
                          scopes=ALL_SCOPES, timestamp=ts())
    genesis = registry.get("zyel")
    assert genesis.genesis and genesis.role == "human"
    assert set(genesis.scopes) == set(ALL_SCOPES)


def test_h1_appended_register_event_grants_nothing(tmp_path):
    path = tmp_path / "identities.jsonl"
    registry, _human = genesis_registry(path)
    mallory = KeyPair.generate()
    data = {"identity_id": "mallory",
            "public_key": mallory.public_key.hex(), "role": "human",
            "scopes": sorted(ALL_SCOPES), "expires_at": None,
            "recovery_id": None, "genesis": False}
    signed = make_signed_payload(mallory, "mallory", CTX_REGISTER,
                                 data, timestamp=ts(seconds=30))
    append_event(path, "register", data, "mallory",
                 mallory.fingerprint, signed["signature"],
                 ts(seconds=30), nonce=signed["nonce"])
    reloaded = IdentityRegistry(path)
    assert reloaded.get("mallory").scopes == ()
    assert reloaded.get("mallory").role == "unprivileged"
    with pytest.raises(ValueError, match="authority"):
        verify(reloaded, approval(mallory, "mallory",
                                  timestamp=ts(seconds=40)),
               now=ts(seconds=40))


def test_h1_anchor_and_genesis_pinning(tmp_path):
    path = tmp_path / "identities.jsonl"
    registry, human = genesis_registry(path)
    anchor = registry.anchor()
    IdentityRegistry(path, expected_anchor=anchor,
                     expected_genesis_fingerprint=human.fingerprint)
    with pytest.raises(ValueError, match="genesis fingerprint"):
        IdentityRegistry(
            path, expected_genesis_fingerprint="a" * 64)
    with pytest.raises(ValueError, match="anchor"):
        IdentityRegistry(path, expected_anchor=(1, "b" * 64))
    with pytest.raises(ValueError, match="anchor"):
        ReceiptLedger(identity_registry=registry,
                      expected_registry_anchor=(9, "b" * 64))
    # Prefix anchor still matches after the registry grows.
    registry.register("agent-1", KeyPair.generate(), role="agent",
                      scopes=[], timestamp=ts())
    registry.check_expected(expected_anchor=anchor)


def test_m1_forged_nonce_use_fails_load(tmp_path):
    path = tmp_path / "identities.jsonl"
    registry, human = genesis_registry(path)
    agent = KeyPair.generate()
    registry.register("agent-1", agent, role="agent", scopes=[],
                      timestamp=ts())
    registry.delegate("del-1", "zyel", human, "agent-1",
                      ["skill_apply"], expires_at=ts(hours=1),
                      max_uses=1, timestamp=ts())
    data = {"identity_id": "agent-1", "nonce": "burn",
            "context": CTX_APPROVAL, "payload_hash": "a" * 64,
            "delegation_id": "del-1", "scope": "skill_apply",
            "signed_at": ts(seconds=10),
            "signer_fingerprint": agent.fingerprint}
    append_event(path, "nonce_use", data, "agent-1",
                 agent.fingerprint, "00" * 64, ts(seconds=30))
    with pytest.raises(ValueError, match="signature invalid"):
        IdentityRegistry(path)


def test_m1_consume_nonce_requires_approver_key(reg):
    registry, human, _agent = reg
    signed = approval(human, "zyel")
    with pytest.raises(ValueError, match="nonce_signer_keypair"):
        registry.verify_signed_payload(
            signed, expected_context=CTX_APPROVAL,
            scope="skill_apply", now=ts(seconds=10),
            consume_nonce=True)
    with pytest.raises(ValueError, match="nonce_signer_keypair"):
        registry.verify_signed_payload(
            signed, expected_context=CTX_APPROVAL,
            scope="skill_apply", now=ts(seconds=10),
            consume_nonce=True,
            nonce_signer_keypair=KeyPair.generate())


def make_chain():
    registry, human = genesis_registry()
    agent1, agent2 = KeyPair.generate(), KeyPair.generate()
    registry.register("agent-1", agent1, role="agent", scopes=[],
                      timestamp=ts())
    registry.register("agent-2", agent2, role="agent", scopes=[],
                      timestamp=ts())
    registry.delegate("del-1", "zyel", human, "agent-1",
                      ["skill_apply"], expires_at=ts(hours=2),
                      can_redelegate=True, timestamp=ts())
    registry.delegate("del-2", "agent-1", agent1, "agent-2",
                      ["skill_apply"], expires_at=ts(hours=2),
                      timestamp=ts())
    return registry, human, agent1, agent2


def test_m2_chain_valid_and_child_expiry_capped():
    registry, _human, agent1, agent2 = make_chain()
    result = verify(registry, approval(agent2, "agent-2"),
                    consume_nonce=True)
    assert result["delegation_id"] == "del-2"
    assert result["root_id"] == "zyel"
    # Child expiry beyond parent expiry refused at creation.
    registry2, human2 = genesis_registry()
    a1, a2 = KeyPair.generate(), KeyPair.generate()
    registry2.register("agent-1", a1, role="agent", scopes=[],
                       timestamp=ts())
    registry2.register("agent-2", a2, role="agent", scopes=[],
                       timestamp=ts())
    registry2.delegate("del-1", "zyel", human2, "agent-1",
                       ["skill_apply"], expires_at=ts(hours=1),
                       can_redelegate=True, timestamp=ts())
    with pytest.raises(ValueError, match="exceeds parent"):
        registry2.delegate("del-2", "agent-1", a1, "agent-2",
                           ["skill_apply"], expires_at=ts(hours=2),
                           timestamp=ts())


def test_m2_chain_expiry_parent_and_root_revocation():
    # Use after parent (and child) expiry.
    registry, _h, _a1, agent2 = make_chain()
    late = approval(agent2, "agent-2", timestamp=ts(hours=3))
    with pytest.raises(ValueError, match="authority"):
        verify(registry, late, now=ts(hours=3), window_seconds=60)
    # Revoking the parent delegation kills the child.
    registry, human, _a1, agent2 = make_chain()
    registry.revoke_delegation("del-1", human,
                               timestamp=ts(seconds=5))
    with pytest.raises(ValueError, match="authority"):
        verify(registry, approval(agent2, "agent-2"))
    # Revoking the root human kills the grandchild.
    registry, human, _a1, agent2 = make_chain()
    registry.revoke("zyel", human, timestamp=ts(seconds=5))
    with pytest.raises(ValueError, match="authority"):
        verify(registry, approval(agent2, "agent-2"))


def test_m3_retroactive_future_and_backdated_refused():
    registry, human = genesis_registry()
    agent = KeyPair.generate()
    registry.register("agent-1", agent, role="agent", scopes=[],
                      timestamp=ts())
    signed = approval(agent, "agent-1", timestamp=ts(seconds=10))
    registry.delegate("del-late", "zyel", human, "agent-1",
                      ["skill_apply"], expires_at=ts(hours=2),
                      timestamp=ts(seconds=60))
    # Delegation created after signing does not authorize it.
    with pytest.raises(ValueError, match="authority"):
        registry.verify_signed_payload(
            signed, expected_context=CTX_APPROVAL,
            scope="skill_apply", historical=True)
    # Future-dated delegation does not authorize use now.
    registry2, human2 = genesis_registry()
    agent2 = KeyPair.generate()
    registry2.register("agent-1", agent2, role="agent", scopes=[],
                       timestamp=ts())
    registry2.delegate("del-future", "zyel", human2, "agent-1",
                       ["skill_apply"], expires_at=ts(hours=3),
                       timestamp=ts(hours=1))
    with pytest.raises(ValueError, match="authority"):
        verify(registry2, approval(agent2, "agent-1"))
    # Backdated event appended after later events fails monotonicity.
    with pytest.raises(ValueError, match="monotonic"):
        registry2.register("late", KeyPair.generate(), role="agent",
                           scopes=[], timestamp=ts())
    # Grant after signing does not retroactively authorize.
    registry3, human3 = genesis_registry()
    agent3 = KeyPair.generate()
    registry3.register("agent-1", agent3, role="agent", scopes=[],
                       timestamp=ts())
    verdict_signed = make_signed_payload(
        agent3, "agent-1", CTX_VERDICT, {"x": 1},
        timestamp=ts(seconds=10))
    registry3.grant("zyel", human3, "agent-1", ["verdict_sign"],
                    role="agent", timestamp=ts(seconds=60))
    with pytest.raises(ValueError, match="authority"):
        registry3.verify_signed_payload(
            verdict_signed, expected_context=CTX_VERDICT,
            scope="verdict_sign", historical=True)


def test_m5_ledger_identity_default_and_legacy_labelling(reg):
    registry, _human, agent = reg
    # Registry supplied => identity required by default.
    ledger = ReceiptLedger(identity_registry=registry)
    assert ledger.require_identity_signature is True
    with pytest.raises(ValueError, match="identity-signed"):
        ledger.append(_verdict())
    # Explicit legacy opt-in is labelled legacy-hmac.
    legacy = ReceiptLedger(identity_registry=registry,
                           require_identity_signature=False)
    legacy.append(_verdict())
    assert legacy.receipt_provenance(1) == "legacy-hmac"
    assert ReceiptLedger().append(_verdict()).seq == 1
    # Identity path labelled with its anchoring (never plain
    # "identity"); loaded receipts unverified.
    verdict = _verdict()
    sign_verdict_identity(
        verdict, agent, "agent-1",
        timestamp=datetime.now(timezone.utc).isoformat())
    ledger.append(verdict, signer_keypair=agent)
    assert ledger.receipt_provenance(1) == "identity-unanchored"
    restored = ReceiptLedger.from_jsonl(ledger.to_jsonl())
    assert restored.provenance == ["unverified-loaded"]


def test_l1_rotation_proof_of_possession(tmp_path):
    path = tmp_path / "identities.jsonl"
    registry, human = genesis_registry(path)
    # Forged rotate to an unowned key (garbage PoP) fails load.
    stranger = KeyPair.generate()
    data = {"identity_id": "zyel",
            "new_public_key": stranger.public_key.hex(),
            "new_key_proof": {"nonce": "n",
                              "timestamp": ts(seconds=30),
                              "signature": "00" * 64}}
    append_event(path, "rotate", data, "zyel", human.fingerprint,
                 "00" * 64, ts(seconds=30))
    with pytest.raises(ValueError):
        IdentityRegistry(path)
    # Small-order new key refused even before PoP checks matter.
    path2 = tmp_path / "id2.jsonl"
    registry2, human2 = genesis_registry(path2)
    data2 = {"identity_id": "zyel",
             "new_public_key": "01" + "00" * 31,
             "new_key_proof": {"nonce": "n",
                               "timestamp": ts(seconds=30),
                               "signature": "00" * 64}}
    append_event(path2, "rotate", data2, "zyel", human2.fingerprint,
                 "00" * 64, ts(seconds=30))
    with pytest.raises(ValueError, match="small-order|curve point"):
        IdentityRegistry(path2)


def test_l2_recovery_role_and_expiry_enforced():
    # Unprivileged (asserted-human only) recovery cannot revoke.
    registry, human = genesis_registry()
    recovery, main_key = KeyPair.generate(), KeyPair.generate()
    registry.register("recovery", recovery, role="human", scopes=[],
                      timestamp=ts())
    registry.register("main", main_key, role="human", scopes=[],
                      recovery_id="recovery", timestamp=ts())
    with pytest.raises(ValueError, match="recovery identity lacks"):
        registry.revoke("main", recovery, signer_id="recovery",
                        timestamp=ts(seconds=5))
    registry.grant("zyel", human, "recovery", [], role="human",
                   timestamp=ts(seconds=6))
    registry.revoke("main", recovery, signer_id="recovery",
                    timestamp=ts(seconds=7))
    assert registry.get("main").status == "revoked"
    # Expired recovery cannot revoke even with granted human role.
    registry2, human2 = genesis_registry()
    recovery2, main2 = KeyPair.generate(), KeyPair.generate()
    registry2.register("recovery", recovery2, role="human",
                       scopes=[], expires_at=ts(hours=1),
                       timestamp=ts())
    registry2.grant("zyel", human2, "recovery", [], role="human",
                    timestamp=ts())
    registry2.register("main", main2, role="human", scopes=[],
                       recovery_id="recovery", timestamp=ts())
    with pytest.raises(ValueError, match="recovery identity"):
        registry2.revoke("main", recovery2, signer_id="recovery",
                         timestamp=ts(hours=2))


def test_h1_appended_self_grant_fails_load(tmp_path):
    path = tmp_path / "identities.jsonl"
    registry, _human = genesis_registry(path)
    attacker = KeyPair.generate()
    registry.register("attacker", attacker, role="agent", scopes=[],
                      timestamp=ts())
    data = {"identity_id": "attacker", "scopes": sorted(ALL_SCOPES),
            "role": "human", "reason": "trust me"}
    signed = make_signed_payload(attacker, "attacker", CTX_GRANT,
                                 data, timestamp=ts(seconds=30))
    append_event(path, "grant", data, "attacker",
                 attacker.fingerprint, signed["signature"],
                 ts(seconds=30), nonce=signed["nonce"])
    with pytest.raises(ValueError, match="identity_admin"):
        IdentityRegistry(path)
