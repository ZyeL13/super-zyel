"""Audit ee34709 slice1 regressions S1-S4 (mocked RPC only).

S1 spoofed recognised-provider recognition; S2 copied-key
pending split; S3 pending clobber on lock loss; S4
pause-after-validate double anchor. No network, no live tx:
FakeChain from test_solana_anchor stands in for the RPC.
"""
import json
import os
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from test_solana_anchor import FakeChain, provider, records  # noqa: E402

from evidence_runtime.checkpoint import (  # noqa: E402
    build_bundle, create_checkpoint, verify_bundle)
from evidence_runtime.identity import IdentityRegistry, KeyPair  # noqa: E402
from evidence_runtime.schema import canonical  # noqa: E402
from evidence_runtime.solana_anchor import (  # noqa: E402
    DEVNET_GENESIS_HASH, LEGACY_ANCHOR_FORMAT, SolanaAnchorError,
    SolanaAnchorProvider, anchor_memo, b58encode,
    build_signed_memo_transaction)

NOW = datetime.now(timezone.utc).isoformat()
BLOCKHASH = bytes(range(32))


@pytest.fixture()
def chain():
    return FakeChain()


@pytest.fixture()
def anchor_key(chain):
    keypair = KeyPair.generate()
    chain.fund(b58encode(keypair.public_key))
    return keypair


def _make_checkpoint(tmp_path, name, notes):
    registry = IdentityRegistry(tmp_path / f"{name}.jsonl")
    signer = KeyPair.generate()
    registry.register("operator", signer, role="human",
                      scopes=["checkpoint_sign"], timestamp=NOW,
                      genesis=True)
    stores = {"receipts": records("receipts", notes),
              "memory": records("memory", ["x"])}
    cp = create_checkpoint(
        stores, seq=1, signer_keypair=signer,
        signer_id="operator", identity_registry=registry,
        expected_genesis_fingerprint=signer.fingerprint,
        created_at=NOW)
    return cp, stores, signer


@pytest.fixture()
def checkpoint(tmp_path):
    return _make_checkpoint(tmp_path, "ids", ["a", "b"])


@pytest.fixture()
def other_checkpoint(tmp_path):
    # Same seq, different hash: the conflicting anchor.
    return _make_checkpoint(tmp_path, "ids-other", ["other"])


def _pending_entry(cp, signer, anchor_key, sig_byte=b"\x01"):
    return {
        "seq": 1, "checkpoint_hash": cp["hash"],
        "signer_fingerprint": signer.fingerprint,
        "tx_signature": b58encode(sig_byte * 64),
        "last_valid_block_height": 1150,
        "submitted_at": time.time(),
        "cluster": "devnet",
        "genesis_hash": DEVNET_GENESIS_HASH,
        "anchoring_pubkey": b58encode(anchor_key.public_key)}


def _write_pending(path, anchor_key, entries):
    path.write_text(canonical({
        "format": "super-zyel/anchor-pending v2",
        "anchoring_pubkey": b58encode(anchor_key.public_key),
        "entries": {str(e["seq"]): e for e in entries}}))


def _read_pending(path):
    return json.loads(path.read_text())["entries"]


# ---------------------------------------------------------------- S1
def _fabricated_record(cp, signer, pubkey):
    return {"seq": 1, "checkpoint_hash": cp["hash"],
            "signer_fingerprint": signer.fingerprint,
            "anchoring_pubkey": pubkey, "status": "anchored",
            "cluster_binding": "genesis-bound",
            "genesis_hash": DEVNET_GENESIS_HASH,
            "cluster": "devnet", "tx_signature": "FAKE",
            "slot": 123}


def test_s1_spoofed_name_provider_no_anchored_credit(
        chain, anchor_key, checkpoint):
    cp, stores, signer = checkpoint
    pubkey = b58encode(anchor_key.public_key)

    class Spoof:
        anchor_kind = "solana-onchain"
        external_publication = True
        anchoring_pubkey_b58 = pubkey
        genesis_hash = DEVNET_GENESIS_HASH
        cluster = "devnet"
        cluster_source = "genesis-hash"

        def fetch_record(self, seq):
            return _fabricated_record(cp, signer, pubkey)

    # The exact S1 trigger: mutable identity strings claimed.
    Spoof.__module__ = "evidence_runtime.solana_anchor"
    Spoof.__qualname__ = "SolanaAnchorProvider"
    result = verify_bundle(
        build_bundle(cp, stores), require_signed=True,
        anchor_provider=Spoof(),
        expected_anchoring_pubkey=pubkey,
        expected_anchor_cluster="devnet")
    assert result["status"] == "PASS-UNANCHORED", result["checks"]
    assert result["anchored"] is False
    details = " ".join(c["detail"] for c in result["checks"])
    assert "on-chain anchor matches" not in details


def test_s1_metaclass_spoof_and_subclass_fall_to_evidence(
        chain, anchor_key, checkpoint):
    cp, stores, signer = checkpoint
    prov = provider(chain, anchor_key)
    prov.publish_record(cp)
    real = prov.fetch_record(1)
    pubkey = prov.anchoring_pubkey_b58

    class SpoofMeta(type):
        def __getattribute__(cls, name):
            if name == "__module__":
                return "evidence_runtime.solana_anchor"
            if name == "__qualname__":
                return "SolanaAnchorProvider"
            return super().__getattribute__(name)

    class MetaSpoof(metaclass=SpoofMeta):
        anchor_kind = "solana-onchain"
        external_publication = True
        anchoring_pubkey_b58 = pubkey
        genesis_hash = DEVNET_GENESIS_HASH
        cluster = "devnet"
        cluster_source = "genesis-hash"

        def fetch_record(self, seq):
            return _fabricated_record(cp, signer, pubkey)

    result = verify_bundle(
        build_bundle(cp, stores), require_signed=True,
        anchor_provider=MetaSpoof(),
        expected_anchoring_pubkey=pubkey,
        expected_anchor_cluster="devnet")
    assert result["status"] == "PASS-UNANCHORED", result["checks"]
    assert result["anchored"] is False

    # Honest subclass with genuine evidence: signed-memo only.
    class Sub(SolanaAnchorProvider):
        pass

    sub = Sub(anchor_key, transport=chain,
              sleep=lambda _s: None,
              accept_no_reconciliation=True)
    sub.fetch_record = lambda seq: dict(real)
    result = verify_bundle(
        build_bundle(cp, stores), require_signed=True,
        anchor_provider=sub, expected_anchoring_pubkey=pubkey,
        expected_anchor_cluster="devnet")
    assert result["status"] == "PASS-SIGNED-MEMO", result["checks"]
    assert result["anchored"] is False


def test_s1_recognised_record_without_evidence_fails(
        chain, anchor_key, checkpoint):
    # Real provider type, fabricated record (monkeypatched
    # fetch): no evidence -> never PASS anchored.
    cp, stores, signer = checkpoint
    prov = provider(chain, anchor_key)
    prov.publish_record(cp)
    real = prov.fetch_record(1)
    pubkey = prov.anchoring_pubkey_b58
    bundle = build_bundle(cp, stores)
    # Genuine fetch (carries evidence) still PASS anchored.
    result = verify_bundle(
        bundle, require_signed=True, anchor_provider=prov,
        expected_anchoring_pubkey=pubkey,
        expected_anchor_cluster="devnet")
    assert result["status"] == "PASS", result["checks"]
    assert result["anchored"] is True
    for broken in (
            {k: v for k, v in real.items() if k != "evidence"},
            {**real, "evidence": {
                **real["evidence"],
                "signature_b58": b58encode(b"\x09" * 64)},
             "tx_signature": b58encode(b"\x09" * 64)},
            # v2 evidence relabelled legacy-unbound: memo
            # genesis binding contradicts the label.
            {**real, "cluster_binding": "legacy-unbound"}):
        prov.fetch_record = lambda seq, b=broken: dict(b)
        result = verify_bundle(
            bundle, require_signed=True, anchor_provider=prov,
            expected_anchoring_pubkey=pubkey,
            expected_anchor_cluster="devnet")
        assert result["status"] == "FAIL", result["checks"]
        assert result["anchored"] is False


def test_s1_recognised_legacy_v1_evidence_still_passes(
        chain, anchor_key, checkpoint):
    cp, stores, signer = checkpoint
    legacy = canonical({
        "format": LEGACY_ANCHOR_FORMAT, "seq": 1,
        "checkpoint_hash": cp["hash"],
        "signer_fingerprint": signer.fingerprint})
    chain.inject(build_signed_memo_transaction(
        anchor_key, BLOCKHASH, legacy))
    prov = provider(chain, anchor_key)
    result = verify_bundle(
        build_bundle(cp, stores), require_signed=True,
        anchor_provider=prov,
        expected_anchoring_pubkey=prov.anchoring_pubkey_b58,
        expected_anchor_cluster="devnet")
    assert result["status"] == "PASS", result["checks"]
    assert result["anchored"] is True


# ---------------------------------------------------------------- S2
def test_s2_copied_key_shares_canonical_pending(
        chain, anchor_key, checkpoint, other_checkpoint,
        tmp_path, monkeypatch):
    cp, _, _ = checkpoint
    other, _, _ = other_checkpoint
    monkeypatch.setenv(
        "SUPER_ZYEL_STATE_DIR", str(tmp_path / "state"))
    dir_a, dir_b = tmp_path / "a", tmp_path / "b"
    dir_a.mkdir()
    dir_b.mkdir()
    anchor_key.save_private(dir_a / "anchor.key")
    shutil.copy(dir_a / "anchor.key", dir_b / "anchor.key")
    os.chmod(dir_b / "anchor.key", 0o600)
    chain.confirm_mode = "never"
    first = SolanaAnchorProvider(
        KeyPair.load_private(dir_a / "anchor.key"),
        transport=chain, sleep=lambda _s: None,
        confirm_attempts=2)
    second = SolanaAnchorProvider(
        KeyPair.load_private(dir_b / "anchor.key"),
        transport=chain, sleep=lambda _s: None,
        confirm_attempts=2)
    assert first.pending_state_path == second.pending_state_path
    assert first.pending_derivation == "canonical-state-dir"
    assert first.publish_record(cp)["status"] == \
        "submitted-unconfirmed"
    assert chain.sent == 1
    # Same key from the copy reconciles, never double-pays
    # under a persisted label.
    record = second.publish_record(cp)
    assert record["status"] == "submitted-unconfirmed"
    assert record["reconciliation"] == "persisted"
    assert chain.sent == 1
    # Conflicting checkpoint from the copy refuses over the
    # shared pending entry.
    with pytest.raises(SolanaAnchorError, match="conflicting"):
        second.publish_record(other)
    assert chain.sent == 1


def test_s2_relative_paths_absolutized_at_load_and_construction(
        chain, anchor_key, checkpoint, tmp_path, monkeypatch):
    cp, _, _ = checkpoint
    monkeypatch.setenv(
        "SUPER_ZYEL_STATE_DIR", str(tmp_path / "state"))
    dir_a, dir_b = tmp_path / "a", tmp_path / "b"
    dir_a.mkdir()
    dir_b.mkdir()
    anchor_key.save_private(dir_a / "anchor.key")
    shutil.copy(dir_a / "anchor.key", dir_b / "anchor.key")
    os.chmod(dir_b / "anchor.key", 0o600)
    monkeypatch.chdir(dir_a)
    loaded_a = KeyPair.load_private("anchor.key")
    assert loaded_a.source_path == dir_a / "anchor.key"
    prov_a = SolanaAnchorProvider(
        loaded_a, transport=chain, sleep=lambda _s: None)
    monkeypatch.chdir(dir_b)
    loaded_b = KeyPair.load_private("anchor.key")
    assert loaded_b.source_path == dir_b / "anchor.key"
    prov_b = SolanaAnchorProvider(
        loaded_b, transport=chain, sleep=lambda _s: None)
    # Relative spelling in two cwds, same key: one pending.
    assert prov_a.pending_state_path == prov_b.pending_state_path
    # Explicit relative pending path/dir absolutized at
    # construction: later cwd change cannot move them.
    monkeypatch.chdir(dir_a)
    explicit = SolanaAnchorProvider(
        anchor_key, transport=chain, sleep=lambda _s: None,
        pending_state_path="pend.json")
    by_dir = SolanaAnchorProvider(
        anchor_key, transport=chain, sleep=lambda _s: None,
        pending_state_dir="statedir")
    monkeypatch.chdir(dir_b)
    assert explicit.pending_state_path == dir_a / "pend.json"
    assert by_dir.pending_state_path.parent == dir_a / "statedir"
    chain.confirm_mode = "never"
    explicit2 = SolanaAnchorProvider(
        anchor_key, transport=chain, sleep=lambda _s: None,
        pending_state_path=explicit.pending_state_path,
        confirm_attempts=1)
    assert explicit2.publish_record(cp)["status"] == \
        "submitted-unconfirmed"
    assert (dir_a / "pend.json").exists()
    assert not (dir_b / "pend.json").exists()


def test_s2_blank_state_env_refused_and_label_honest(
        chain, anchor_key, checkpoint, tmp_path, monkeypatch):
    monkeypatch.setenv("SUPER_ZYEL_STATE_DIR", "  ")
    key_path = tmp_path / "anchor.key"
    anchor_key.save_private(key_path)
    with pytest.raises(ValueError, match="SUPER_ZYEL_STATE_DIR"):
        SolanaAnchorProvider(
            KeyPair.load_private(key_path), transport=chain,
            sleep=lambda _s: None)
    # In-memory key, no path: refused shape, label must not
    # claim an acceptance that never happened.
    monkeypatch.delenv("SUPER_ZYEL_STATE_DIR")
    raw = SolanaAnchorProvider(
        KeyPair.generate(), transport=chain,
        sleep=lambda _s: None)
    assert raw.pending_state_path is None
    assert raw.reconciliation_label == \
        "none-not-accepted-publish-refused"


def test_s2_explicit_path_ignores_symlinked_unused_state_dir(
        chain, anchor_key, checkpoint, tmp_path):
    cp, _, _ = checkpoint
    target = tmp_path / "elsewhere"
    target.mkdir()
    link = tmp_path / "linkdir"
    link.symlink_to(target, target_is_directory=True)
    prov = provider(
        chain, anchor_key,
        pending_state_path=tmp_path / "pend.json",
        pending_state_dir=link)
    assert prov.publish_record(cp)["status"] == "anchored"


# ---------------------------------------------------------------- S3
def test_s3_abort_cleanup_preserves_current_holder_entries(
        chain, anchor_key, checkpoint, other_checkpoint,
        tmp_path):
    cp, _, signer = checkpoint
    other, _, other_signer = other_checkpoint
    pending = tmp_path / "anchor-pending.json"
    prov = provider(chain, anchor_key,
                    pending_state_path=pending,
                    lock_stale_seconds=60)
    holder_entries = [
        _pending_entry(other, other_signer, anchor_key,
                       b"\x02"),
        {**_pending_entry(cp, signer, anchor_key, b"\x03"),
         "seq": 2}]
    real_validate = prov._validate_lock_ownership

    def steal_and_write(handle):
        # Current holder takes the lock and persists its own
        # entries before our pre-send validation.
        lock = pending.with_name(pending.name + ".lock")
        lock.write_text(canonical({
            "format": "super-zyel/anchor-publish-lock v1",
            "token": "current-holder", "pid": 99999,
            "anchoring_pubkey": prov.anchoring_pubkey_b58,
            "acquired_at": time.time()}))
        _write_pending(pending, anchor_key, holder_entries)
        return real_validate(handle)

    prov._validate_lock_ownership = steal_and_write
    with pytest.raises(SolanaAnchorError,
                       match="ownership lost"):
        prov.publish_record(cp)
    assert chain.sent == 0
    # Neither holder entry erased by our abort cleanup.
    entries = _read_pending(pending)
    assert entries["1"]["tx_signature"] == \
        holder_entries[0]["tx_signature"]
    assert entries["2"]["tx_signature"] == \
        holder_entries[1]["tx_signature"]


def test_s3_clear_only_own_entry_merge_preserves_others(
        chain, anchor_key, checkpoint, other_checkpoint,
        tmp_path):
    cp, _, signer = checkpoint
    other, _, other_signer = other_checkpoint
    pending = tmp_path / "anchor-pending.json"
    ours = _pending_entry(cp, signer, anchor_key, b"\x04")
    theirs = {**_pending_entry(other, other_signer,
                               anchor_key, b"\x05"), "seq": 2}
    _write_pending(pending, anchor_key, [ours, theirs])
    prov = provider(chain, anchor_key,
                    pending_state_path=pending,
                    lock_stale_seconds=60)
    handle = prov._acquire_file_lock()
    prov._active_lock_handle = handle
    try:
        # Wrong-signature clear removes nothing.
        assert prov._clear_pending(
            1, tx_signature=b58encode(b"\x06" * 64)) is True
        assert set(_read_pending(pending)) == {"1", "2"}
        # Own clear removes only seq 1; seq 2 preserved.
        assert prov._clear_pending(
            1, tx_signature=ours["tx_signature"]) is True
        entries = _read_pending(pending)
        assert set(entries) == {"2"}
        assert entries["2"]["tx_signature"] == \
            theirs["tx_signature"]
        # Lock lost: clear writes nothing at all.
        lock = pending.with_name(pending.name + ".lock")
        lock.write_text(canonical({
            "format": "super-zyel/anchor-publish-lock v1",
            "token": "someone-else", "pid": 99999,
            "anchoring_pubkey": prov.anchoring_pubkey_b58,
            "acquired_at": time.time()}))
        assert prov._clear_pending(
            2, tx_signature=theirs["tx_signature"]) is False
        assert set(_read_pending(pending)) == {"2"}
    finally:
        prov._active_lock_handle = None
        prov._release_file_lock(handle)


def test_s3_merge_upsert_preserves_other_seq_entry(
        chain, anchor_key, checkpoint, other_checkpoint,
        tmp_path):
    cp, _, signer = checkpoint
    other, _, other_signer = other_checkpoint
    pending = tmp_path / "anchor-pending.json"
    theirs = {**_pending_entry(other, other_signer,
                               anchor_key, b"\x07"), "seq": 2}
    _write_pending(pending, anchor_key, [theirs])
    chain.confirm_mode = "never"
    prov = provider(chain, anchor_key,
                    pending_state_path=pending,
                    confirm_attempts=1)
    assert prov.publish_record(cp)["status"] == \
        "submitted-unconfirmed"
    entries = _read_pending(pending)
    assert set(entries) == {"1", "2"}
    assert entries["2"]["tx_signature"] == \
        theirs["tx_signature"]


def test_s3_existing_anchor_clear_preserves_conflicting_pending(
        chain, anchor_key, checkpoint, other_checkpoint,
        tmp_path):
    cp, _, _ = checkpoint
    other, _, other_signer = other_checkpoint
    pending = tmp_path / "anchor-pending.json"
    prov = provider(chain, anchor_key,
                    pending_state_path=pending)
    assert prov.publish_record(cp)["status"] == "anchored"
    conflicting = _pending_entry(
        other, other_signer, anchor_key, b"\x08")
    _write_pending(pending, anchor_key, [conflicting])
    record = prov.publish_record(cp)
    assert record["already_anchored"] is True
    entries = _read_pending(pending)
    assert entries["1"]["tx_signature"] == \
        conflicting["tx_signature"]


# ---------------------------------------------------------------- S4
def test_s4_stealer_refuses_over_pre_written_pending(
        chain, anchor_key, checkpoint, other_checkpoint,
        tmp_path):
    # Pause-after-validate shape: holder persisted its
    # pending entry, then pauses; stealer takes the lock and
    # tries a conflicting anchor -- it must refuse over the
    # pending entry, and the holder then aborts on lost
    # ownership. Nobody pays, seq not poisoned.
    cp, _, _ = checkpoint
    other, _, _ = other_checkpoint
    pending = tmp_path / "anchor-pending.json"
    holder = provider(chain, anchor_key,
                      pending_state_path=pending,
                      lock_stale_seconds=60)
    real_validate = holder._validate_lock_ownership
    thief_errors = []

    def pause_then_validate(handle):
        lock = pending.with_name(pending.name + ".lock")
        old = time.time() - 3600
        os.utime(lock, (old, old))  # holder paused past stale
        thief = provider(chain, anchor_key,
                         pending_state_path=pending,
                         lock_stale_seconds=60)
        try:
            thief.publish_record(other)
        except SolanaAnchorError as exc:
            thief_errors.append(str(exc))
        return real_validate(handle)

    holder._validate_lock_ownership = pause_then_validate
    with pytest.raises(SolanaAnchorError,
                       match="ownership lost"):
        holder.publish_record(cp)
    assert chain.sent == 0
    assert thief_errors and "conflicting" in thief_errors[0]
    entries = _read_pending(pending)
    assert entries["1"]["checkpoint_hash"] == cp["hash"]


def test_s4_pending_replaced_before_send_aborts(
        chain, anchor_key, checkpoint, other_checkpoint,
        tmp_path):
    cp, _, _ = checkpoint
    other, _, other_signer = other_checkpoint
    pending = tmp_path / "anchor-pending.json"
    prov = provider(chain, anchor_key,
                    pending_state_path=pending,
                    lock_stale_seconds=60)
    real_validate = prov._validate_lock_ownership
    replacer = _pending_entry(
        other, other_signer, anchor_key, b"\x09")

    def replace_then_validate(handle):
        _write_pending(pending, anchor_key, [replacer])
        return real_validate(handle)

    prov._validate_lock_ownership = replace_then_validate
    with pytest.raises(SolanaAnchorError,
                       match="changed before send"):
        prov.publish_record(cp)
    assert chain.sent == 0
    # Replacer's entry preserved by our abort cleanup.
    assert _read_pending(pending)["1"]["tx_signature"] == \
        replacer["tx_signature"]


def test_s4_stale_heartbeat_fails_validation_token_ours(
        chain, anchor_key, tmp_path):
    pending = tmp_path / "anchor-pending.json"
    prov = provider(chain, anchor_key,
                    pending_state_path=pending,
                    lock_stale_seconds=60)
    handle = prov._acquire_file_lock()
    try:
        lock = pending.with_name(pending.name + ".lock")
        old = time.time() - 3600
        os.utime(lock, (old, old))
        with pytest.raises(SolanaAnchorError, match="stale"):
            prov._validate_lock_ownership(handle)
    finally:
        prov._release_file_lock(handle)
    assert not pending.with_name(
        pending.name + ".lock").exists()


def test_s4_release_restores_successor_lock(
        chain, anchor_key, tmp_path):
    pending = tmp_path / "anchor-pending.json"
    prov = provider(chain, anchor_key,
                    pending_state_path=pending,
                    lock_stale_seconds=60)
    handle = prov._acquire_file_lock()
    lock = pending.with_name(pending.name + ".lock")
    # Displaced during a pause: successor owns the path.
    lock.write_text(canonical({
        "format": "super-zyel/anchor-publish-lock v1",
        "token": "successor", "pid": 99999,
        "anchoring_pubkey": prov.anchoring_pubkey_b58,
        "acquired_at": time.time()}))
    prov._release_file_lock(handle)
    token, _ = prov._read_lock(lock)
    assert token == "successor"


def test_s4_heartbeat_never_refreshes_successor_lock(
        chain, anchor_key, tmp_path):
    pending = tmp_path / "anchor-pending.json"
    prov = provider(chain, anchor_key,
                    pending_state_path=pending,
                    lock_stale_seconds=0.3)
    handle = prov._acquire_file_lock()
    lock = pending.with_name(pending.name + ".lock")
    lock.write_text(canonical({
        "format": "super-zyel/anchor-publish-lock v1",
        "token": "successor", "pid": 99999,
        "anchoring_pubkey": prov.anchoring_pubkey_b58,
        "acquired_at": time.time()}))
    old = time.time() - 3600
    os.utime(lock, (old, old))
    time.sleep(0.45)  # several heartbeat ticks
    assert handle["lost"] is True
    assert abs(lock.stat().st_mtime - old) < 1
    prov._release_file_lock(handle)
    token, _ = prov._read_lock(lock)
    assert token == "successor"


def test_s4_post_send_lock_loss_not_reported_anchored(
        chain, anchor_key, checkpoint, tmp_path):
    cp, _, _ = checkpoint
    pending = tmp_path / "anchor-pending.json"
    prov = provider(chain, anchor_key,
                    pending_state_path=pending,
                    lock_stale_seconds=60)
    real_confirm = prov._confirm

    def confirm_then_steal(record):
        confirmed = real_confirm(record)
        lock = pending.with_name(pending.name + ".lock")
        lock.write_text(canonical({
            "format": "super-zyel/anchor-publish-lock v1",
            "token": "someone-else", "pid": 99999,
            "anchoring_pubkey": prov.anchoring_pubkey_b58,
            "acquired_at": time.time()}))
        return confirmed

    prov._confirm = confirm_then_steal
    with pytest.raises(SolanaAnchorError,
                       match="not reporting anchored"):
        prov.publish_record(cp)
    assert chain.sent == 1
    # Republish reconciles the confirmed anchor, no new fee.
    pending.with_name(pending.name + ".lock").unlink()
    record = provider(
        chain, anchor_key,
        pending_state_path=pending).publish_record(cp)
    assert record["already_anchored"] is True
    assert chain.sent == 1


def test_s4_post_send_conflict_surfaces_poisoned(
        chain, anchor_key, checkpoint, other_checkpoint,
        tmp_path):
    cp, _, _ = checkpoint
    other, _, other_signer = other_checkpoint
    pending = tmp_path / "anchor-pending.json"
    prov = provider(chain, anchor_key,
                    pending_state_path=pending)
    real_confirm = prov._confirm

    def confirm_then_conflict(record):
        confirmed = real_confirm(record)
        memo = anchor_memo(other, DEVNET_GENESIS_HASH)
        chain.inject(build_signed_memo_transaction(
            anchor_key, BLOCKHASH, memo))
        return confirmed

    prov._confirm = confirm_then_conflict
    with pytest.raises(SolanaAnchorError, match="poison"):
        prov.publish_record(cp)
    assert chain.sent == 1
