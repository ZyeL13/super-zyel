"""Phase 3 verifiable ledger: checkpoints, Merkle proofs, bundles."""
import copy
import json
from datetime import datetime, timezone

import pytest

from evidence_runtime.checkpoint import (
    LocalFileAnchorProvider, build_bundle, checkpoint_workspace,
    collect_workspace_stores, create_checkpoint, export_bundle,
    inclusion_proof, load_bundle, merkle_root, validate_records,
    verify_bundle, verify_inclusion)
from evidence_runtime.identity import IdentityRegistry, KeyPair
from evidence_runtime.schema import GENESIS, canonical, sha256_hex

NOW = datetime.now(timezone.utc).isoformat()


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
    registry = IdentityRegistry(tmp_path / "identities.jsonl")
    keypair = KeyPair.generate()
    registry.register("operator", keypair, role="human",
                      scopes=["checkpoint_sign"], timestamp=NOW)
    return registry, keypair


@pytest.fixture()
def stores():
    return {"receipts": records("receipts", ["a", "b", "c"]),
            "memory": records("memory", ["x", "y"])}


def signed_cp(stores, signer, seq=1, prev=None):
    registry, keypair = signer
    return create_checkpoint(
        stores, seq=seq, prev_checkpoint=prev,
        signer_keypair=keypair, signer_id="operator",
        identity_registry=registry, created_at=NOW)


def test_signed_bundle_verifies_independently(stores, signer):
    cp = signed_cp(stores, signer)
    bundle = build_bundle(cp, stores, proof_indices={"memory": [0, 1]})
    result = verify_bundle(
        bundle, expected_fingerprint=signer[1].fingerprint,
        require_signed=True)
    assert result["status"] == "PASS" and result["signed"]


def test_unsigned_checkpoint_is_weaker_and_labelled(stores):
    cp = create_checkpoint(stores, seq=1, created_at=NOW)
    bundle = build_bundle(cp, stores)
    assert verify_bundle(bundle)["status"] == "PASS"
    assert verify_bundle(bundle)["signed"] is False
    assert verify_bundle(bundle, require_signed=True)["status"] == "FAIL"
    assert verify_bundle(
        bundle, expected_fingerprint="a" * 64)["status"] == "FAIL"


def test_forged_signature_fails(stores, signer):
    cp = signed_cp(stores, signer)
    bundle = build_bundle(cp, stores)
    bundle["checkpoint"]["signature"] = "ab" * 64
    assert verify_bundle(bundle)["status"] == "FAIL"
    # Re-signing the tampered body with a different key: hash no
    # longer matches the committed checkpoint hash either.
    other = KeyPair.generate()
    bundle2 = build_bundle(cp, stores)
    bundle2["checkpoint"]["signer"]["public_key"] = \
        other.public_key.hex()
    bundle2["checkpoint"]["signer"]["fingerprint"] = other.fingerprint
    assert verify_bundle(bundle2)["status"] == "FAIL"


def test_signer_scope_and_registry_enforced(stores, tmp_path):
    registry = IdentityRegistry(tmp_path / "id.jsonl")
    keypair = KeyPair.generate()
    registry.register("agent", keypair, role="agent",
                      scopes=["verdict_sign"], timestamp=NOW)
    with pytest.raises(ValueError, match="checkpoint_sign"):
        create_checkpoint(stores, seq=1, signer_keypair=keypair,
                          signer_id="agent",
                          identity_registry=registry, created_at=NOW)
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


def test_truncation_vs_previous_checkpoint_fails(stores, signer):
    cp1 = signed_cp(stores, signer)
    truncated = {"receipts": stores["receipts"][:1],
                 "memory": stores["memory"]}
    cp2 = signed_cp(truncated, signer, seq=2, prev=cp1)
    bundle = build_bundle(cp2, truncated, previous_checkpoint=cp1)
    assert verify_bundle(
        bundle, previous_checkpoint=cp1)["status"] == "FAIL"


def test_rewrite_prefix_vs_previous_fails(stores, signer):
    cp1 = signed_cp(stores, signer)
    rewritten = {"receipts": records("receipts", ["a", "B", "c", "d"]),
                 "memory": stores["memory"]}
    cp2 = signed_cp(rewritten, signer, seq=2, prev=cp1)
    bundle = build_bundle(cp2, rewritten, previous_checkpoint=cp1,
                          proof_indices={"receipts": [3]})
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


def test_seq_regression_and_replay_fail(stores, signer):
    cp1 = signed_cp(stores, signer)
    grown = {"receipts": records("receipts", ["a", "b", "c", "d"]),
             "memory": stores["memory"]}
    cp2 = signed_cp(grown, signer, seq=2, prev=cp1)
    # Replay checkpoint 1 as current against trusted checkpoint 2.
    bundle = build_bundle(cp1, stores)
    assert verify_bundle(
        bundle, previous_checkpoint=cp2)["status"] == "FAIL"
    with pytest.raises(ValueError, match="seq"):
        signed_cp(grown, signer, seq=1, prev=cp1)
    with pytest.raises(ValueError, match="seq"):
        signed_cp(grown, signer, seq=3, prev=cp1)


def test_merkle_proofs_all_indices_and_tamper():
    hashes = [sha256_hex(f"r{i}") for i in range(9)]
    root = merkle_root(hashes)
    for i in range(9):
        proof = inclusion_proof(hashes, i)
        assert verify_inclusion(hashes[i], i, 9, proof, root)
        assert not verify_inclusion(hashes[i], (i + 1) % 9, 9,
                                    proof, root)
        bad = copy.deepcopy(proof)
        bad[0]["hash"] = sha256_hex("evil")
        assert not verify_inclusion(hashes[i], i, 9, bad, root)
    assert merkle_root([]) != merkle_root(hashes[:1])
    assert not verify_inclusion(hashes[0], 0, 9, [], root)


def test_proof_tamper_in_bundle_fails(stores, signer):
    cp = signed_cp(stores, signer)
    bundle = build_bundle(cp, stores, proof_indices={"receipts": [1]})
    bundle["stores"]["receipts"]["proofs"][0]["record_hash"] = \
        sha256_hex("forged")
    assert verify_bundle(bundle)["status"] == "FAIL"


@pytest.mark.parametrize("mutate", [
    lambda b: b.update(format="nope"),
    lambda b: b["checkpoint"].update(seq=True),
    lambda b: b["checkpoint"].update(seq="1"),
    lambda b: b["checkpoint"]["stores"]["receipts"].update(length=-1),
    lambda b: b["checkpoint"]["stores"]["receipts"].update(
        head_hash="zz"),
    lambda b: b.update(extra=1),
    lambda b: b["stores"].pop("memory"),
    lambda b: b["checkpoint"].update(created_at="garbage"),
])
def test_type_confusion_fails_closed(stores, signer, mutate):
    cp = signed_cp(stores, signer)
    bundle = build_bundle(cp, stores)
    mutate(bundle)
    assert verify_bundle(bundle)["status"] == "FAIL"


def test_export_load_roundtrip_and_symlink_refusal(
        stores, signer, tmp_path):
    cp = signed_cp(stores, signer)
    bundle = build_bundle(cp, stores)
    path = export_bundle(bundle, tmp_path / "bundle.json")
    assert verify_bundle(load_bundle(path))["status"] == "PASS"
    link = tmp_path / "link.json"
    link.symlink_to(path)
    with pytest.raises(ValueError, match="symlink"):
        export_bundle(bundle, link)
    with pytest.raises(ValueError, match="symlink"):
        load_bundle(link)
    with pytest.raises(ValueError):
        export_bundle(bundle, tmp_path / ".." / "escape.json")


def test_duplicate_keys_rejected_on_load(stores, signer, tmp_path):
    cp = signed_cp(stores, signer)
    path = tmp_path / "dup.json"
    path.write_text('{"format": "x", "format": "y"}')
    with pytest.raises(ValueError, match="duplicate"):
        load_bundle(path)


def test_workspace_collection_and_checkpoint(tmp_path, signer):
    (tmp_path / "receipts.jsonl").write_text(
        "\n".join(canonical(r) for r in records("receipts", ["a"])))
    (tmp_path / "memory.jsonl").write_text(
        "\n".join(canonical(r) for r in records("memory", ["x", "y"])))
    collected = collect_workspace_stores(tmp_path)
    assert {"receipts", "memory"} <= set(collected)
    registry, keypair = signer
    cp, stores = checkpoint_workspace(
        tmp_path, seq=1, signer_keypair=keypair,
        signer_id="operator", identity_registry=registry,
        created_at=NOW)
    bundle = build_bundle(cp, stores)
    assert verify_bundle(bundle, require_signed=True)["status"] == "PASS"
    # Present-but-invalid store fails closed, never skipped.
    (tmp_path / "plans.jsonl").write_text('{"seq": 1}\n')
    with pytest.raises(ValueError):
        collect_workspace_stores(tmp_path)


def test_real_skills_receipts_checkpoint():
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    stores = collect_workspace_stores(root)
    assert "skill_receipts" in stores and "cycles" in stores
    cp = create_checkpoint(stores, seq=1, created_at=NOW)
    bundle = build_bundle(cp, stores)
    assert verify_bundle(bundle)["status"] == "PASS"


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


def test_invalid_store_refused_at_checkpoint():
    bad = records("receipts", ["a"])
    bad[0]["note"] = "tampered after hashing"
    assert validate_records(bad)
    with pytest.raises(ValueError, match="invalid store"):
        create_checkpoint({"receipts": bad}, seq=1, created_at=NOW)
