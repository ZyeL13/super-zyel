"""Phase 3 verifiable ledger: checkpoints, Merkle proofs, bundles.

Includes regression tests for the 9f1d3d7 audit checkpoint findings
H2/H3/M6/M7/M8/L6/L7/L8/L9/L10: unanchored verification is a
distinct non-success status, dropped stores fail, proofs-mode
consistency is a real RFC 6962 proof, signer continuity/rotation is
enforced against a verifier-supplied previous checkpoint only,
coverage/absent stores are explicit, and malformed bundles fail
closed without raising."""
import copy
import json
from datetime import datetime, timedelta, timezone

import pytest

from evidence_runtime.checkpoint import (
    LocalFileAnchorProvider, build_bundle, checkpoint_hash,
    checkpoint_workspace, collect_workspace_stores, consistency_proof,
    create_checkpoint, empty_root, export_bundle, inclusion_proof,
    load_bundle, merkle_root, store_commit, validate_records,
    verify_bundle, verify_consistency, verify_exit_code,
    verify_inclusion, _signing_bytes)
from evidence_runtime.identity import IdentityRegistry, KeyPair
from evidence_runtime.schema import GENESIS, canonical, sha256_hex

NOW_DT = datetime.now(timezone.utc)
NOW = NOW_DT.isoformat()


def records(store, notes):
    out, prev = [], GENESIS
    for i, note in enumerate(notes, start=1):
        rec = {"seq": i, "store": store, "note": note,
               "recorded_at": NOW, "prev_hash": prev}
        rec["hash"] = sha256_hex(canonical(rec))
        out.append(rec)
        prev = rec["hash"]
    return out


@pytest.fixture()
def signer(tmp_path):
    registry = IdentityRegistry(tmp_path / "signer-identities.jsonl")
    keypair = KeyPair.generate()
    # Grant-based identity: registration alone confers no scopes;
    # the genesis operator holds every granted scope.
    registry.register("operator", keypair, role="human",
                      scopes=["checkpoint_sign"], timestamp=NOW,
                      genesis=True)
    return registry, keypair


@pytest.fixture()
def stores():
    return {"receipts": records("receipts", ["a", "b", "c"]),
            "memory": records("memory", ["x", "y"])}


def signed_cp(stores, signer, seq=1, prev=None, **kw):
    registry, keypair = signer
    kw.setdefault("expected_genesis_fingerprint",
                  keypair.fingerprint)
    return create_checkpoint(
        stores, seq=seq, prev_checkpoint=prev,
        signer_keypair=keypair, signer_id="operator",
        identity_registry=registry, created_at=NOW, **kw)


def resign(cp, keypair):
    """Recompute hash + signature after a deliberate mutation, the
    way a signer (honest or attacker) producing that checkpoint
    would."""
    cp = copy.deepcopy(cp)
    cp["hash"] = checkpoint_hash(cp)
    cp["signature"] = keypair.sign(_signing_bytes(cp)).hex()
    return cp


def checks_by_name(result):
    return {c["name"]: c for c in result["checks"]}


# ------------------------------------------------------------- H2 anchor
def test_signed_bundle_verifies_independently(stores, signer):
    cp = signed_cp(stores, signer)
    bundle = build_bundle(cp, stores, proof_indices={"memory": [0, 1]})
    result = verify_bundle(
        bundle, expected_fingerprint=signer[1].fingerprint,
        require_signed=True)
    assert result["status"] == "PASS" and result["signed"]
    assert result["anchored"] is True
    assert verify_exit_code(result) == 0


def test_fabricated_history_unanchored_by_default(stores):
    # H2 trigger: fresh attacker key impersonating "operator".
    attacker = KeyPair.generate()
    cp = create_checkpoint(
        stores, seq=1, signer_keypair=attacker,
        signer_id="operator", created_at=NOW)
    bundle = build_bundle(cp, stores)
    for kw in ({}, {"require_signed": True}):
        result = verify_bundle(bundle, **kw)
        assert result["status"] == "PASS-UNANCHORED"
        assert result["anchored"] is False
        assert result["signer_id"] == "operator"
        assert verify_exit_code(result) != 0
        anchor = checks_by_name(result)["checkpoint:anchor"]
        assert anchor["status"] == "warn"
        assert "UNANCHORED" in anchor["detail"]
        assert "unverified" in anchor["detail"]
    # Pinning the real operator fingerprint rejects it; pinning the
    # attacker's own fingerprint is the verifier's explicit choice.
    assert verify_bundle(
        bundle, expected_fingerprint="a" * 64)["status"] == "FAIL"
    assert verify_bundle(
        bundle, expected_fingerprint=attacker.fingerprint
    )["status"] == "PASS"


def test_unsigned_checkpoint_is_weaker_and_labelled(stores):
    cp = create_checkpoint(stores, seq=1, created_at=NOW)
    bundle = build_bundle(cp, stores)
    result = verify_bundle(bundle)
    assert result["status"] == "PASS-UNANCHORED"
    assert result["signed"] is False and result["anchored"] is False
    assert verify_exit_code(result) != 0
    assert verify_bundle(bundle, require_signed=True)["status"] == "FAIL"
    assert verify_bundle(
        bundle, expected_fingerprint="a" * 64)["status"] == "FAIL"


def test_pinned_seq_gt_1_without_prev_is_unanchored(stores, signer):
    # L7/H2: pin alone does not exclude replay of an old checkpoint
    # when the predecessor was not supplied.
    cp1 = signed_cp(stores, signer)
    grown = {"receipts": records("receipts", ["a", "b", "c", "d"]),
             "memory": stores["memory"]}
    cp2 = signed_cp(grown, signer, seq=2, prev=cp1)
    bundle = build_bundle(cp2, grown, previous_checkpoint=cp1)
    result = verify_bundle(
        bundle, expected_fingerprint=signer[1].fingerprint,
        require_signed=True)
    assert result["status"] == "PASS-UNANCHORED"
    # With the trusted predecessor supplied, the same pin anchors.
    result = verify_bundle(
        bundle, expected_fingerprint=signer[1].fingerprint,
        previous_checkpoint=cp1, require_signed=True)
    assert result["status"] == "PASS" and result["anchored"]


def test_trusted_prev_continuity_anchors_without_pin(stores, signer):
    cp1 = signed_cp(stores, signer)
    grown = {"receipts": records("receipts", ["a", "b", "c", "d"]),
             "memory": stores["memory"]}
    cp2 = signed_cp(grown, signer, seq=2, prev=cp1)
    bundle = build_bundle(cp2, grown)
    result = verify_bundle(bundle, previous_checkpoint=cp1)
    assert result["status"] == "PASS" and result["anchored"]


def test_forged_signature_fails(stores, signer):
    cp = signed_cp(stores, signer)
    bundle = build_bundle(cp, stores)
    bundle["checkpoint"]["signature"] = "ab" * 64
    assert verify_bundle(bundle)["status"] == "FAIL"
    other = KeyPair.generate()
    bundle2 = build_bundle(cp, stores)
    bundle2["checkpoint"]["signer"]["public_key"] = \
        other.public_key.hex()
    bundle2["checkpoint"]["signer"]["fingerprint"] = other.fingerprint
    assert verify_bundle(bundle2)["status"] == "FAIL"


def test_signer_scope_and_registry_enforced(stores, tmp_path):
    registry = IdentityRegistry(tmp_path / "id.jsonl")
    admin = KeyPair.generate()
    registry.register("admin", admin, role="human", scopes=[],
                      timestamp=NOW, genesis=True)
    keypair = KeyPair.generate()
    # Requesting checkpoint_sign at registration grants nothing.
    registry.register("agent", keypair, role="agent",
                      scopes=["checkpoint_sign"], timestamp=NOW)
    with pytest.raises(ValueError, match="checkpoint_sign"):
        create_checkpoint(stores, seq=1, signer_keypair=keypair,
                          signer_id="agent",
                          identity_registry=registry,
                          expected_genesis_fingerprint=
                          admin.fingerprint, created_at=NOW)
    # An admin grant of the scope makes it effective.
    registry.grant("admin", admin, "agent", ["checkpoint_sign"],
                   timestamp=NOW)
    cp = create_checkpoint(stores, seq=1, signer_keypair=keypair,
                           signer_id="agent",
                           identity_registry=registry,
                           expected_genesis_fingerprint=
                           admin.fingerprint, created_at=NOW)
    assert cp["signer"]["identity_id"] == "agent"
    with pytest.raises(ValueError, match="unsigned"):
        create_checkpoint(stores, seq=1, identity_registry=registry,
                          created_at=NOW)


def test_tampered_record_and_length_lie_fail(stores, signer):
    cp = signed_cp(stores, signer)
    bundle = build_bundle(cp, stores)
    bundle["stores"]["receipts"]["records"][1]["note"] = "edited"
    assert verify_bundle(bundle)["status"] == "FAIL"
    bundle = build_bundle(cp, stores)
    bundle["stores"]["receipts"]["records"] = \
        bundle["stores"]["receipts"]["records"][:2]
    assert verify_bundle(bundle)["status"] == "FAIL"


def test_store_head_swap_fails(stores, signer):
    cp = signed_cp(stores, signer)
    bundle = build_bundle(cp, stores)
    bundle["stores"]["receipts"], bundle["stores"]["memory"] = \
        bundle["stores"]["memory"], bundle["stores"]["receipts"]
    assert verify_bundle(bundle)["status"] == "FAIL"


# ------------------------------------------- H3 dropped / retired stores
def test_dropped_store_vs_trusted_prev_fails(stores, signer):
    # H3 trigger: best-case verifier (pin + trusted prev + signed).
    cp1 = signed_cp(stores, signer)
    subset = {"receipts": stores["receipts"]}
    # create_checkpoint refuses the silent drop...
    with pytest.raises(ValueError, match="dropped"):
        signed_cp(subset, signer, seq=2, prev=cp1)
    # ...and a checkpoint produced some other way (mutated+resigned
    # by the genuine signer) still FAILs verification.
    cp2 = signed_cp(stores, signer, seq=2, prev=cp1)
    cp2["stores"] = {"receipts": cp2["stores"]["receipts"]}
    cp2["coverage"] = ["receipts"]
    cp2 = resign(cp2, signer[1])
    bundle = build_bundle(cp2, subset, previous_checkpoint=cp1)
    result = verify_bundle(
        bundle, previous_checkpoint=cp1, require_signed=True,
        expected_fingerprint=signer[1].fingerprint)
    assert result["status"] == "FAIL"
    assert checks_by_name(result)[
        "store:memory:retirement"]["status"] == "fail"


def test_renamed_store_vs_trusted_prev_fails(stores, signer):
    cp1 = signed_cp(stores, signer)
    renamed = {"receipts": stores["receipts"],
               "memories": stores["memory"]}
    cp2 = create_checkpoint(
        renamed, seq=1, signer_keypair=signer[1],
        signer_id="operator", created_at=NOW)
    cp2["seq"] = 2
    cp2["prev_checkpoint_hash"] = cp1["hash"]
    cp2 = resign(cp2, signer[1])
    bundle = build_bundle(cp2, renamed, previous_checkpoint=cp1)
    assert verify_bundle(
        bundle, previous_checkpoint=cp1)["status"] == "FAIL"


def test_signed_retirement_allows_store_to_leave(stores, signer):
    cp1 = signed_cp(stores, signer)
    subset = {"receipts": records("receipts", ["a", "b", "c", "d"])}
    cp2 = signed_cp(subset, signer, seq=2, prev=cp1,
                    retire_stores=["memory"])
    assert cp2["coverage"] == ["receipts"]
    assert cp2["retired_stores"] == [{
        "store": "memory", "prev_length": 2,
        "prev_head_hash": stores["memory"][-1]["hash"]}]
    bundle = build_bundle(cp2, subset, previous_checkpoint=cp1)
    result = verify_bundle(bundle, previous_checkpoint=cp1)
    assert result["status"] == "PASS" and result["anchored"]


def test_forged_retirement_record_fails(stores, signer):
    cp1 = signed_cp(stores, signer)
    subset = {"receipts": stores["receipts"]}
    cp2 = signed_cp(subset, signer, seq=2, prev=cp1,
                    retire_stores=["memory"])
    cp2["retired_stores"][0]["prev_length"] = 99
    cp2 = resign(cp2, signer[1])
    bundle = build_bundle(cp2, subset, previous_checkpoint=cp1)
    assert verify_bundle(
        bundle, previous_checkpoint=cp1)["status"] == "FAIL"
    # Retirement for a store that was never in prev also fails.
    cp3 = signed_cp(stores, signer, seq=2, prev=cp1)
    cp3["retired_stores"] = [{
        "store": "ghost", "prev_length": 0,
        "prev_head_hash": GENESIS}]
    cp3 = resign(cp3, signer[1])
    bundle = build_bundle(cp3, stores, previous_checkpoint=cp1)
    assert verify_bundle(
        bundle, previous_checkpoint=cp1)["status"] == "FAIL"


def test_retirement_create_side_validation(stores, signer):
    cp1 = signed_cp(stores, signer)
    with pytest.raises(ValueError, match="both covered and retired"):
        signed_cp(stores, signer, seq=2, prev=cp1,
                  retire_stores=["memory"])
    with pytest.raises(ValueError, match="cannot retire"):
        signed_cp({"receipts": stores["receipts"]}, signer, seq=2,
                  prev=cp1, retire_stores=["ghost"])
    with pytest.raises(ValueError, match="prev checkpoint"):
        create_checkpoint(stores, seq=1, retire_stores=["memory"],
                          created_at=NOW)


def test_added_store_vs_trusted_prev_fails(stores, signer):
    cp1 = signed_cp({"receipts": stores["receipts"]}, signer)
    # N4: creation refuses to mint what its verifier would FAIL.
    with pytest.raises(ValueError, match="own verifier FAILs"):
        signed_cp(stores, signer, seq=2, prev=cp1)
    # A hand-crafted/resigned equivalent still FAILs verification.
    cp2 = signed_cp(stores, signer)
    cp2["seq"] = 2
    cp2["prev_checkpoint_hash"] = cp1["hash"]
    cp2 = resign(cp2, signer[1])
    bundle = build_bundle(cp2, stores, previous_checkpoint=cp1)
    assert verify_bundle(
        bundle, previous_checkpoint=cp1)["status"] == "FAIL"


# ------------------------------------- truncation / rewrite / consistency
def test_truncation_vs_previous_checkpoint_fails(stores, signer):
    cp1 = signed_cp(stores, signer)
    truncated = {"receipts": stores["receipts"][:1],
                 "memory": stores["memory"]}
    with pytest.raises(ValueError, match="own verifier FAILs"):
        signed_cp(truncated, signer, seq=2, prev=cp1)
    cp2 = signed_cp(truncated, signer)
    cp2["seq"] = 2
    cp2["prev_checkpoint_hash"] = cp1["hash"]
    cp2 = resign(cp2, signer[1])
    bundle = build_bundle(cp2, truncated, previous_checkpoint=cp1)
    assert verify_bundle(
        bundle, previous_checkpoint=cp1)["status"] == "FAIL"


def test_rewrite_prefix_vs_previous_fails(stores, signer):
    cp1 = signed_cp(stores, signer)
    rewritten = {"receipts": records("receipts", ["a", "B", "c", "d"]),
                 "memory": stores["memory"]}
    with pytest.raises(ValueError, match="own verifier FAILs"):
        signed_cp(rewritten, signer, seq=2, prev=cp1)
    cp2 = signed_cp(rewritten, signer)
    cp2["seq"] = 2
    cp2["prev_checkpoint_hash"] = cp1["hash"]
    cp2 = resign(cp2, signer[1])
    for proof_indices in (None, {"receipts": [3]}):
        bundle = build_bundle(cp2, rewritten,
                              previous_checkpoint=cp1,
                              proof_indices=proof_indices)
        assert verify_bundle(
            bundle, previous_checkpoint=cp1)["status"] == "FAIL"


def test_append_consistency_passes_full_and_proofs(stores, signer):
    cp1 = signed_cp(stores, signer)
    grown = {"receipts": records("receipts", ["a", "b", "c", "d"]),
             "memory": stores["memory"]}
    cp2 = signed_cp(grown, signer, seq=2, prev=cp1)
    for proof_indices in (None, {"receipts": [3], "memory": [0]}):
        bundle = build_bundle(cp2, grown, previous_checkpoint=cp1,
                              proof_indices=proof_indices)
        assert verify_bundle(
            bundle, previous_checkpoint=cp1,
            require_signed=True)["status"] == "PASS"


def test_proofs_mode_prefix_rewrite_retaining_head_fails(
        stores, signer):
    # M6 trigger: new tree [x, y, old_head, z] -- old head retained
    # at its index, prefix rewritten. The RFC 6962 consistency
    # proof must reject it even pinned + trusted prev.
    cp1 = signed_cp(stores, signer)
    old_head = stores["receipts"][-1]["hash"]
    crafted = [sha256_hex("x"), sha256_hex("y"), old_head,
               sha256_hex("z")]
    cp2 = signed_cp(stores, signer, seq=2, prev=cp1)
    cp2["stores"]["receipts"] = {
        "length": 4, "head_hash": crafted[-1],
        "merkle_root": merkle_root(crafted, "receipts"),
        "absent": False}
    cp2 = resign(cp2, signer[1])
    bundle = {
        "format": "super-zyel/proof-bundle v2",
        "checkpoint": cp2, "previous_checkpoint": cp1,
        "stores": {
            "receipts": {
                "mode": "proofs",
                "proofs": [{"index": 3, "record_hash": crafted[3],
                            "proof": inclusion_proof(
                                crafted, 3, "receipts")}],
                "consistency_proof": {
                    "first_length": 3,
                    "proof": consistency_proof(crafted, 3,
                                               "receipts")}},
            "memory": {"mode": "full", "records": stores["memory"]}}}
    result = verify_bundle(
        bundle, previous_checkpoint=cp1, require_signed=True,
        expected_fingerprint=signer[1].fingerprint)
    assert result["status"] == "FAIL"
    assert checks_by_name(result)[
        "store:receipts:consistency"]["status"] == "fail"
    # Head inclusion itself was valid -- consistency is what bites.
    assert checks_by_name(result)[
        "store:receipts:head"]["status"] == "pass"


def test_consistency_proof_exhaustive_small():
    for n in range(1, 25):
        hashes = [sha256_hex(f"r{i}") for i in range(n)]
        root = merkle_root(hashes, "receipts")
        for first in range(1, n + 1):
            proof = consistency_proof(hashes, first, "receipts")
            first_root = merkle_root(hashes[:first], "receipts")
            assert verify_consistency(
                first, first_root, n, root, proof)
            if proof:
                bad = list(proof)
                bad[0] = sha256_hex("evil")
                assert not verify_consistency(
                    first, first_root, n, root, bad)
                assert not verify_consistency(
                    first, first_root, n, root, proof[:-1])
                assert not verify_consistency(
                    first, first_root, n, root,
                    proof + [sha256_hex("extra")])
            if first > 1:
                evil_root = merkle_root(
                    [sha256_hex("x")] + hashes[1:first], "receipts")
                assert not verify_consistency(
                    first, evil_root, n, root, proof)
    assert not verify_consistency(0, "a" * 64, 1, "b" * 64, [])
    assert not verify_consistency(2, "a" * 64, 1, "b" * 64, [])
    assert not verify_consistency(True, "a" * 64, 1, "b" * 64, [])
    assert not verify_consistency(1, "a" * 64, 2, "b" * 64, [[]])


def test_seq_regression_and_replay_fail(stores, signer):
    cp1 = signed_cp(stores, signer)
    grown = {"receipts": records("receipts", ["a", "b", "c", "d"]),
             "memory": stores["memory"]}
    cp2 = signed_cp(grown, signer, seq=2, prev=cp1)
    bundle = build_bundle(cp1, stores)
    assert verify_bundle(
        bundle, previous_checkpoint=cp2)["status"] == "FAIL"
    with pytest.raises(ValueError, match="seq"):
        signed_cp(grown, signer, seq=1, prev=cp1)
    with pytest.raises(ValueError, match="seq"):
        signed_cp(grown, signer, seq=3, prev=cp1)


# ------------------------------------------------- M7 signer continuity
def test_attacker_signer_chained_to_genuine_prev_fails(
        stores, signer):
    cp1 = signed_cp(stores, signer)
    attacker = KeyPair.generate()
    grown = {"receipts": records("receipts", ["a", "b", "c", "d"]),
             "memory": stores["memory"]}
    with pytest.raises(ValueError, match="rotation"):
        create_checkpoint(grown, seq=2, prev_checkpoint=cp1,
                          signer_keypair=attacker,
                          signer_id="operator", created_at=NOW)
    # Produced anyway (mutated+resigned by attacker): continuity
    # check against the trusted prev rejects it without any pin.
    cp2 = signed_cp(grown, signer, seq=2, prev=cp1)
    cp2["signer"] = {"identity_id": "operator",
                     "fingerprint": attacker.fingerprint,
                     "public_key": attacker.public_key.hex()}
    cp2 = resign(cp2, attacker)
    bundle = build_bundle(cp2, grown, previous_checkpoint=cp1)
    result = verify_bundle(bundle, previous_checkpoint=cp1,
                           require_signed=True)
    assert result["status"] == "FAIL"
    assert checks_by_name(result)[
        "checkpoint:signer_continuity"]["status"] == "fail"


def test_prev_signature_corrupted_fails(stores, signer):
    cp1 = signed_cp(stores, signer)
    grown = {"receipts": records("receipts", ["a", "b", "c", "d"]),
             "memory": stores["memory"]}
    cp2 = signed_cp(grown, signer, seq=2, prev=cp1)
    bundle = build_bundle(cp2, grown)
    corrupted_prev = copy.deepcopy(cp1)
    corrupted_prev["signature"] = "cd" * 64
    result = verify_bundle(
        bundle, previous_checkpoint=corrupted_prev,
        expected_fingerprint=signer[1].fingerprint)
    assert result["status"] == "FAIL"
    assert checks_by_name(result)[
        "checkpoint:prev_signature"]["status"] == "fail"


def test_signer_rotation_with_prev_proof_passes(stores, signer):
    cp1 = signed_cp(stores, signer)
    new_key = KeyPair.generate()
    grown = {"receipts": records("receipts", ["a", "b", "c", "d"]),
             "memory": stores["memory"]}
    cp2 = create_checkpoint(
        grown, seq=2, prev_checkpoint=cp1, signer_keypair=new_key,
        signer_id="operator", rotation_prev_keypair=signer[1],
        created_at=NOW)
    bundle = build_bundle(cp2, grown, previous_checkpoint=cp1)
    result = verify_bundle(bundle, previous_checkpoint=cp1)
    assert result["status"] == "PASS" and result["anchored"]


def test_forged_rotation_proof_fails(stores, signer):
    cp1 = signed_cp(stores, signer)
    attacker = KeyPair.generate()
    grown = {"receipts": records("receipts", ["a", "b", "c", "d"]),
             "memory": stores["memory"]}
    # Attacker authorizes itself: rotation signed by the wrong key.
    cp2 = create_checkpoint(
        grown, seq=2, prev_checkpoint=cp1, signer_keypair=attacker,
        signer_id="operator",
        rotation_prev_keypair=signer[1], created_at=NOW)
    # Corrupt the rotation signature (statement no longer verifies
    # under the previous signer's key).
    cp2["signer_rotation"]["signature"] = "ef" * 64
    cp2 = resign(cp2, attacker)
    bundle = build_bundle(cp2, grown, previous_checkpoint=cp1)
    assert verify_bundle(
        bundle, previous_checkpoint=cp1)["status"] == "FAIL"


def test_embedded_prev_never_trusted(stores):
    # Fully fabricated pair, embedded prev only: at most unanchored,
    # and a store drop vs the embedded prev earns no FAIL either --
    # it earns no credit at all, which the status must say.
    attacker = KeyPair.generate()
    cp1 = create_checkpoint(stores, seq=1, signer_keypair=attacker,
                            signer_id="operator", created_at=NOW)
    subset = {"receipts": stores["receipts"]}
    cp2 = create_checkpoint(
        subset, seq=2, prev_checkpoint=cp1,
        signer_keypair=attacker, signer_id="operator",
        retire_stores=["memory"], created_at=NOW)
    bundle = build_bundle(cp2, subset, previous_checkpoint=cp1)
    result = verify_bundle(bundle, require_signed=True)
    assert result["status"] == "PASS-UNANCHORED"
    assert result["anchored"] is False
    assert "NOT trusted" in checks_by_name(result)[
        "checkpoint:embedded_prev"]["detail"]


def test_embedded_prev_mismatch_fails(stores, signer):
    cp1 = signed_cp(stores, signer)
    grown = {"receipts": records("receipts", ["a", "b", "c", "d"]),
             "memory": stores["memory"]}
    cp2 = signed_cp(grown, signer, seq=2, prev=cp1)
    other_prev = signed_cp(
        {"receipts": stores["receipts"]}, signer)
    bundle = build_bundle(cp2, grown, previous_checkpoint=other_prev)
    assert verify_bundle(bundle)["status"] == "FAIL"
    bundle = build_bundle(cp2, grown, previous_checkpoint=cp1)
    assert verify_bundle(
        bundle, previous_checkpoint=other_prev)["status"] == "FAIL"


def test_unsigned_prev_continuity_unproven(stores, signer):
    cp1 = create_checkpoint(stores, seq=1, created_at=NOW)
    grown = {"receipts": records("receipts", ["a", "b", "c", "d"]),
             "memory": stores["memory"]}
    cp2 = signed_cp(grown, signer, seq=2, prev=cp1)
    bundle = build_bundle(cp2, grown, previous_checkpoint=cp1)
    result = verify_bundle(bundle, previous_checkpoint=cp1)
    assert result["status"] == "PASS-UNANCHORED"
    # Pinning the current signer anchors it (prev anchors history).
    result = verify_bundle(
        bundle, previous_checkpoint=cp1,
        expected_fingerprint=signer[1].fingerprint)
    assert result["status"] == "PASS"


# ------------------------------------------------------------ merkle/L6
def test_merkle_proofs_all_indices_and_tamper():
    for n in range(1, 18):
        hashes = [sha256_hex(f"r{i}") for i in range(n)]
        root = merkle_root(hashes, "receipts")
        for i in range(n):
            proof = inclusion_proof(hashes, i, "receipts")
            assert verify_inclusion(
                hashes[i], i, n, proof, root, "receipts")
            assert not verify_inclusion(
                hashes[i], i, n, proof, root, "memory")
            if n > 1:
                assert not verify_inclusion(
                    hashes[i], (i + 1) % n, n, proof, root,
                    "receipts")
                bad = copy.deepcopy(proof)
                bad[0]["hash"] = sha256_hex("evil")
                assert not verify_inclusion(
                    hashes[i], i, n, bad, root, "receipts")
    assert merkle_root([], "receipts") == empty_root("receipts")
    assert merkle_root([], "receipts") != merkle_root([], "memory")
    assert not verify_inclusion(
        sha256_hex("r0"), 0, 9, [], merkle_root(
            [sha256_hex(f"r{i}") for i in range(9)], "receipts"),
        "receipts")


def test_duplicate_last_ambiguity_gone():
    # L6: RFC 6962 shape, no padding duplication.
    a, b, c = (sha256_hex(x) for x in "abc")
    assert merkle_root([a, b, c]) != merkle_root([a, b, c, c])
    proof4 = inclusion_proof([a, b, c, c], 2)
    assert not verify_inclusion(c, 2, 3, proof4,
                                merkle_root([a, b, c]))
    assert not verify_inclusion(c, 3, 3, proof4,
                                merkle_root([a, b, c]))


def test_store_name_bound_into_root(stores):
    # M8: same records under two names commit differently.
    assert store_commit(stores["receipts"], "receipts")[
        "merkle_root"] != store_commit(stores["receipts"], "memory")[
        "merkle_root"]
    cp = create_checkpoint(
        {"receipts": stores["receipts"],
         "memory": stores["receipts"]}, seq=1, created_at=NOW)
    assert cp["stores"]["receipts"]["merkle_root"] \
        != cp["stores"]["memory"]["merkle_root"]
    assert cp["coverage"] == ["memory", "receipts"]


def test_proof_tamper_in_bundle_fails(stores, signer):
    cp = signed_cp(stores, signer)
    bundle = build_bundle(cp, stores, proof_indices={"receipts": [1]})
    bundle["stores"]["receipts"]["proofs"][0]["record_hash"] = \
        sha256_hex("forged")
    assert verify_bundle(bundle)["status"] == "FAIL"


# ------------------------------------------------------------ L10 vacuity
def test_proofs_mode_zero_proofs_nonempty_fails(stores, signer):
    cp = signed_cp(stores, signer)
    bundle = build_bundle(cp, stores, proof_indices={"receipts": []})
    # build_bundle auto-includes the head proof...
    assert bundle["stores"]["receipts"]["proofs"]
    # ...but a hand-stripped bundle must not pass.
    bundle["stores"]["receipts"]["proofs"] = []
    result = verify_bundle(
        bundle, expected_fingerprint=signer[1].fingerprint)
    assert result["status"] == "FAIL"
    assert checks_by_name(result)[
        "store:receipts:head"]["status"] == "fail"


def test_proofs_mode_head_must_be_proven(stores, signer):
    cp = signed_cp(stores, signer)
    bundle = build_bundle(cp, stores, proof_indices={"receipts": [0]})
    proofs = bundle["stores"]["receipts"]["proofs"]
    bundle["stores"]["receipts"]["proofs"] = [
        p for p in proofs if p["index"] != 2]
    assert verify_bundle(bundle)["status"] == "FAIL"
    # Head hash swapped for a hash not in the tree (resigned).
    cp2 = copy.deepcopy(cp)
    cp2["stores"]["receipts"]["head_hash"] = sha256_hex("ghost")
    cp2 = resign(cp2, signer[1])
    bundle2 = build_bundle(cp, stores, proof_indices={"receipts": [2]})
    bundle2["checkpoint"] = cp2
    assert verify_bundle(bundle2)["status"] == "FAIL"


def test_empty_store_root_and_proofs(stores, signer):
    with_empty = {"receipts": stores["receipts"], "memory": []}
    cp = signed_cp(with_empty, signer)
    assert cp["stores"]["memory"] == {
        "length": 0, "head_hash": GENESIS,
        "merkle_root": empty_root("memory"), "absent": False}
    bundle = build_bundle(cp, with_empty,
                          proof_indices={"memory": []})
    assert verify_bundle(
        bundle, expected_fingerprint=signer[1].fingerprint
    )["status"] == "PASS"
    # Bogus empty root (resigned by genuine signer) fails shape.
    cp2 = copy.deepcopy(cp)
    cp2["stores"]["memory"]["merkle_root"] = sha256_hex("bogus")
    cp2 = resign(cp2, signer[1])
    bundle2 = build_bundle(cp, with_empty)
    bundle2["checkpoint"] = cp2
    assert verify_bundle(bundle2)["status"] == "FAIL"


def test_absent_store_marker_distinct_from_empty(stores, signer):
    with_absent = {"receipts": stores["receipts"], "memory": None}
    cp = signed_cp(with_absent, signer)
    assert cp["stores"]["memory"]["absent"] is True
    assert cp["coverage"] == ["memory", "receipts"]
    bundle = build_bundle(cp, with_absent)
    assert bundle["stores"]["memory"] == {"mode": "absent"}
    assert verify_bundle(
        bundle, expected_fingerprint=signer[1].fingerprint
    )["status"] == "PASS"
    # Absent entry against a present commit, and vice versa.
    bundle2 = build_bundle(signed_cp(stores, signer), stores)
    bundle2["stores"]["memory"] = {"mode": "absent"}
    assert verify_bundle(bundle2)["status"] == "FAIL"
    bundle3 = build_bundle(cp, with_absent)
    bundle3["stores"]["memory"] = {"mode": "full", "records": []}
    assert verify_bundle(bundle3)["status"] == "FAIL"


def test_store_deleted_then_absent_vs_prev_fails(stores, signer):
    # M8+H3: file deleted, next checkpoint commits absent marker;
    # length drop vs trusted prev fails (not a clean PASS).
    cp1 = signed_cp(stores, signer)
    deleted = {"receipts": stores["receipts"], "memory": None}
    with pytest.raises(ValueError, match="own verifier FAILs"):
        signed_cp(deleted, signer, seq=2, prev=cp1)
    cp2 = signed_cp(deleted, signer)
    cp2["seq"] = 2
    cp2["prev_checkpoint_hash"] = cp1["hash"]
    cp2 = resign(cp2, signer[1])
    bundle = build_bundle(cp2, deleted, previous_checkpoint=cp1)
    result = verify_bundle(bundle, previous_checkpoint=cp1)
    assert result["status"] == "FAIL"
    assert "absent" in checks_by_name(result)[
        "store:memory:monotonic"]["detail"]


# ------------------------------------------------------------------- L7
def test_timestamp_sanity_vs_prev_and_clock(stores, signer):
    cp1 = signed_cp(stores, signer)
    grown = {"receipts": records("receipts", ["a", "b", "c", "d"]),
             "memory": stores["memory"]}
    # Backdated vs prev (resigned).
    cp2 = signed_cp(grown, signer, seq=2, prev=cp1)
    cp2["created_at"] = (NOW_DT - timedelta(days=365)).isoformat()
    cp2 = resign(cp2, signer[1])
    bundle = build_bundle(cp2, grown, previous_checkpoint=cp1)
    assert verify_bundle(
        bundle, previous_checkpoint=cp1)["status"] == "FAIL"
    # Absurd future vs prev and vs verifier clock.
    cp3 = signed_cp(grown, signer, seq=2, prev=cp1)
    cp3["created_at"] = "2999-01-01T00:00:00+00:00"
    cp3 = resign(cp3, signer[1])
    bundle = build_bundle(cp3, grown, previous_checkpoint=cp1)
    assert verify_bundle(
        bundle, previous_checkpoint=cp1)["status"] == "FAIL"
    assert verify_bundle(bundle)["status"] == "FAIL"
    # Create-side backdating refused too.
    with pytest.raises(ValueError, match="created_at"):
        create_checkpoint(
            grown, seq=2, prev_checkpoint=cp1,
            signer_keypair=signer[1], signer_id="operator",
            created_at=(NOW_DT - timedelta(days=1)).isoformat())


def test_seq_999_self_signed_unanchored(stores):
    attacker = KeyPair.generate()
    cp = create_checkpoint(stores, seq=1, signer_keypair=attacker,
                           signer_id="operator", created_at=NOW)
    cp["seq"] = 999
    cp["prev_checkpoint_hash"] = sha256_hex("nowhere")
    cp = resign(cp, attacker)
    bundle = build_bundle(cp, stores)
    result = verify_bundle(bundle, require_signed=True)
    assert result["status"] == "PASS-UNANCHORED"
    assert verify_exit_code(result) != 0


# ------------------------------------------------------------------- L8
@pytest.mark.parametrize("mutate", [
    lambda b: b.update(format="nope"),
    lambda b: b["checkpoint"].update(seq=True),
    lambda b: b["checkpoint"].update(seq="1"),
    lambda b: b["checkpoint"].update(seq=2 ** 70),
    lambda b: b["checkpoint"]["stores"]["receipts"].update(length=-1),
    lambda b: b["checkpoint"]["stores"]["receipts"].update(
        length=True),
    lambda b: b["checkpoint"]["stores"]["receipts"].update(
        head_hash="zz"),
    lambda b: b["checkpoint"]["stores"]["receipts"].update(
        absent="yes"),
    lambda b: b["checkpoint"].update(coverage=["receipts"]),
    lambda b: b["checkpoint"].update(coverage="receipts"),
    lambda b: b["checkpoint"].update(retired_stores=[{"store": []}]),
    lambda b: b["checkpoint"].update(signer_rotation={"x": 1}),
    lambda b: b.update(extra=1),
    lambda b: b["stores"].pop("memory"),
    lambda b: b["checkpoint"].update(created_at="garbage"),
    lambda b: b["stores"]["receipts"].update(mode="proofs",
                                             proofs="nope"),
    lambda b: b["stores"].update(receipts=None),
    lambda b: b.update(previous_checkpoint=[]),
    lambda b: b.update(previous_checkpoint={"seq": 1}),
])
def test_type_confusion_fails_closed(stores, signer, mutate):
    cp = signed_cp(stores, signer)
    bundle = build_bundle(cp, stores)
    mutate(bundle)
    assert verify_bundle(bundle)["status"] == "FAIL"


@pytest.mark.parametrize("bad_index", [[], {}, True, "0", 1.5, None])
def test_proof_index_type_confusion_fails_closed(
        stores, signer, bad_index):
    cp = signed_cp(stores, signer)
    bundle = build_bundle(cp, stores, proof_indices={"receipts": [1]})
    bundle["stores"]["receipts"]["proofs"][0]["index"] = bad_index
    assert verify_bundle(bundle)["status"] == "FAIL"


@pytest.mark.parametrize("bad_bundle", [None, [], "x", 42, {}])
def test_non_bundle_input_fails_closed(bad_bundle):
    result = verify_bundle(bad_bundle)
    assert result["status"] == "FAIL"
    assert result["anchored"] is False


def test_deep_nesting_fails_closed(stores, signer, tmp_path):
    cp = signed_cp(stores, signer)
    bundle = build_bundle(cp, stores)
    deep = current = {}
    for _ in range(5000):
        current["x"] = {}
        current = current["x"]
    bundle["stores"]["receipts"]["records"][0]["deep"] = deep
    assert verify_bundle(bundle)["status"] == "FAIL"
    path = tmp_path / "deep.json"
    path.write_text('{"x":' * 20000 + "1" + "}" * 20000)
    with pytest.raises(ValueError):
        load_bundle(path)


def test_malformed_consistency_proof_fails_closed(stores, signer):
    cp1 = signed_cp(stores, signer)
    grown = {"receipts": records("receipts", ["a", "b", "c", "d"]),
             "memory": stores["memory"]}
    cp2 = signed_cp(grown, signer, seq=2, prev=cp1)
    for bad in ([], {"first_length": "3", "proof": []},
                {"first_length": 3, "proof": [[]]},
                {"first_length": 3, "proof": "x"},
                {"first_length": 2, "proof": []}):
        bundle = build_bundle(cp2, grown, previous_checkpoint=cp1,
                              proof_indices={"receipts": [3]})
        bundle["stores"]["receipts"]["consistency_proof"] = bad
        assert verify_bundle(
            bundle, previous_checkpoint=cp1)["status"] == "FAIL"


def test_export_load_roundtrip_and_symlink_refusal(
        stores, signer, tmp_path):
    cp = signed_cp(stores, signer)
    bundle = build_bundle(cp, stores)
    path = export_bundle(bundle, tmp_path / "bundle.json")
    loaded = load_bundle(path)
    assert verify_bundle(loaded)["status"] == "PASS-UNANCHORED"
    assert verify_bundle(
        loaded, expected_fingerprint=signer[1].fingerprint
    )["status"] == "PASS"
    link = tmp_path / "link.json"
    link.symlink_to(path)
    with pytest.raises(ValueError, match="symlink"):
        export_bundle(bundle, link)
    with pytest.raises(ValueError, match="symlink"):
        load_bundle(link)
    with pytest.raises(ValueError):
        export_bundle(bundle, tmp_path / ".." / "escape.json")


def test_duplicate_keys_rejected_on_load(stores, signer, tmp_path):
    path = tmp_path / "dup.json"
    path.write_text('{"format": "x", "format": "y"}')
    with pytest.raises(ValueError, match="duplicate"):
        load_bundle(path)


# ------------------------------------------------------- M8 workspace
def test_workspace_collection_and_checkpoint(tmp_path, signer):
    (tmp_path / "receipts.jsonl").write_text(
        "\n".join(canonical(r) for r in records("receipts", ["a"])))
    (tmp_path / "memory.jsonl").write_text(
        "\n".join(canonical(r) for r in records("memory", ["x", "y"])))
    collected = collect_workspace_stores(tmp_path)
    assert collected["receipts"] and collected["memory"]
    # Known-but-missing stores are explicit absent markers.
    assert collected["planning"] is None
    assert collected["identity"] is None
    assert collected["skill_receipts"] is None
    assert collected["cycles"] is None
    registry, keypair = signer
    cp, stores = checkpoint_workspace(
        tmp_path, seq=1, signer_keypair=keypair,
        signer_id="operator", identity_registry=registry,
        expected_genesis_fingerprint=keypair.fingerprint,
        created_at=NOW)
    assert cp["stores"]["planning"]["absent"] is True
    assert set(cp["coverage"]) == set(collected)
    bundle = build_bundle(cp, stores)
    assert verify_bundle(bundle, require_signed=True)[
        "status"] == "PASS-UNANCHORED"
    assert verify_bundle(
        bundle, expected_fingerprint=keypair.fingerprint
    )["status"] == "PASS"
    # Present-but-invalid store fails closed, never skipped.
    (tmp_path / "plans.jsonl").write_text('{"seq": 1}\n')
    with pytest.raises(ValueError):
        collect_workspace_stores(tmp_path)


def test_workspace_expected_stores_subset(tmp_path):
    (tmp_path / "receipts.jsonl").write_text(
        "\n".join(canonical(r) for r in records("receipts", ["a"])))
    collected = collect_workspace_stores(
        tmp_path, expected_stores=["receipts", "memory"])
    assert set(collected) == {"receipts", "memory"}
    assert collected["memory"] is None
    with pytest.raises(ValueError, match="unknown"):
        collect_workspace_stores(tmp_path, expected_stores=["nope"])
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(ValueError, match="no known stores"):
        collect_workspace_stores(empty)


def test_workspace_symlinks_fail_closed(tmp_path):
    (tmp_path / "receipts.jsonl").write_text(
        "\n".join(canonical(r) for r in records("receipts", ["a"])))
    # Symlinked cycles dir: previously silently skipped.
    real_cycles = tmp_path / "real_cycles"
    real_cycles.mkdir()
    (tmp_path / "skills").mkdir()
    (tmp_path / "skills" / "cycles").symlink_to(real_cycles)
    with pytest.raises(ValueError, match="symlink"):
        collect_workspace_stores(tmp_path)
    # Broken symlink store file: not an absent marker.
    (tmp_path / "skills" / "cycles").unlink()
    (tmp_path / "memory.jsonl").symlink_to(tmp_path / "missing.jsonl")
    with pytest.raises(ValueError, match="symlink"):
        collect_workspace_stores(tmp_path)


def test_real_skills_receipts_checkpoint():
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    stores = collect_workspace_stores(root)
    assert stores["skill_receipts"] and stores["cycles"]
    cp = create_checkpoint(stores, seq=1, created_at=NOW)
    bundle = build_bundle(cp, stores)
    # Unsigned: internally consistent, explicitly unanchored.
    assert verify_bundle(bundle)["status"] == "PASS-UNANCHORED"


# ------------------------------------------------------------------- L9
def test_local_anchor_provider(stores, signer, tmp_path):
    cp = signed_cp(stores, signer)
    provider = LocalFileAnchorProvider(tmp_path / "anchors.jsonl")
    assert provider.fetch(1) is None
    assert provider.publish(cp) == cp["hash"]
    assert provider.fetch(1) == cp["hash"]
    assert provider.publish(cp) == cp["hash"]  # idempotent
    other = create_checkpoint(stores, seq=1, created_at=NOW)
    with pytest.raises(ValueError, match="conflicting"):
        provider.publish(other)


def test_anchor_provider_hardening(stores, signer, tmp_path):
    cp = signed_cp(stores, signer)
    provider = LocalFileAnchorProvider(tmp_path / "anchors.jsonl")
    provider.publish(cp)
    for bad_seq in (True, "1", 0, -1, 1.5, None):
        with pytest.raises(ValueError):
            provider.fetch(bad_seq)
    # Malformed lines fail cleanly as ValueError.
    for content in ('{"seq": true, "checkpoint_hash": "%s"}\n'
                    % cp["hash"],
                    '{"seq": 1, "checkpoint_hash": "bogus"}\n',
                    '{"seq": 1}\n',
                    'not json\n',
                    '[1, 2]\n',
                    '{"seq": 1, "checkpoint_hash": "%s"}\n'
                    '{"seq": 1, "checkpoint_hash": "%s"}\n'
                    % (cp["hash"], "a" * 64)):
        bad = tmp_path / "bad.jsonl"
        bad.write_text(content)
        with pytest.raises(ValueError):
            LocalFileAnchorProvider(bad).fetch(1)
    # Symlinked parent and symlinked file refused.
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    link_dir = tmp_path / "linkdir"
    link_dir.symlink_to(real_dir)
    with pytest.raises(ValueError, match="symlink"):
        LocalFileAnchorProvider(
            link_dir / "anchors.jsonl").publish(cp)
    link_file = tmp_path / "link.jsonl"
    link_file.symlink_to(tmp_path / "anchors.jsonl")
    with pytest.raises(ValueError, match="symlink"):
        LocalFileAnchorProvider(link_file).fetch(1)
    with pytest.raises(ValueError, match="symlink"):
        LocalFileAnchorProvider(link_file).publish(cp)


def test_anchor_publish_fsyncs(stores, signer, tmp_path, monkeypatch):
    import evidence_runtime.checkpoint as checkpoint_module
    calls = []
    monkeypatch.setattr(
        checkpoint_module.os, "fsync",
        lambda fd: calls.append(fd))
    cp = signed_cp(stores, signer)
    LocalFileAnchorProvider(tmp_path / "anchors.jsonl").publish(cp)
    assert len(calls) >= 2  # file + parent directory


def test_invalid_store_refused_at_checkpoint():
    bad = records("receipts", ["a"])
    bad[0]["note"] = "tampered after hashing"
    assert validate_records(bad)
    with pytest.raises(ValueError, match="invalid store"):
        create_checkpoint({"receipts": bad}, seq=1, created_at=NOW)


def test_coverage_recorded_for_subset_checkpoint(stores):
    cp = create_checkpoint(
        {"receipts": stores["receipts"]}, seq=1, created_at=NOW)
    assert cp["coverage"] == ["receipts"]
    assert json.loads(canonical(cp))["coverage"] == ["receipts"]


def test_cli_verify_bundle_unanchored_never_exits_zero(
        tmp_path, stores, signer):
    # H2 at the shipped CLI: fabricated history signed by a fresh
    # key impersonating "operator" is PASS-UNANCHORED exit 3,
    # never plain PASS; pinning the real fingerprint exits 0.
    from evidence_runtime.cli import main, run_verify_bundle
    attacker = KeyPair.generate()
    fake = create_checkpoint(
        stores, seq=1, signer_keypair=attacker,
        signer_id="operator", created_at=NOW)
    path = export_bundle(build_bundle(fake, stores),
                         tmp_path / "fake.json")
    lines = []
    assert run_verify_bundle(str(path), out=lines.append) == 3
    assert "PASS-UNANCHORED" in lines[0]
    assert main(["verify-bundle", str(path)]) == 3
    assert main(["verify-bundle", str(path), "--require-signed"]) == 3
    registry, keypair = signer
    real = signed_cp(stores, signer)
    real_path = export_bundle(build_bundle(real, stores),
                              tmp_path / "real.json")
    assert main(["verify-bundle", str(real_path),
                 "--fingerprint", keypair.fingerprint,
                 "--require-signed"]) == 0
    assert main(["verify-bundle", str(real_path),
                 "--fingerprint", attacker.fingerprint]) == 1
    assert main(["verify-bundle", str(real_path), "--bogus"]) == 2
