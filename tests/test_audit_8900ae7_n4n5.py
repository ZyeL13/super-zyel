"""Audit 8900ae7 N4/N5 regressions (mocked/local only).

N4: a raised promote (working-log symlink swap, IO/save
failure after the semantic assert) leaves semantic memory
unchanged; retry is the first promotion, not corroboration.
N5: pending merge install never clobbers another holder's
entry, including pauses simulated at the replace / rename /
link install seams; claim leftovers union-read, corrupt /
symlink state still refused, 0600 preserved. No network,
no live tx.
"""
import json
import os
import time

import pytest

from evidence_runtime.identity import KeyPair
from evidence_runtime.memory import SemanticMemory
from evidence_runtime.schema import GENESIS, EvidenceRef, canonical
from evidence_runtime.solana_anchor import (
    DEVNET_GENESIS_HASH, SolanaAnchorError, SolanaAnchorProvider,
    b58encode)
from evidence_runtime.working_memory import WorkingMemory

T0 = "2026-12-31T00:00:00+00:00"
T1 = "2026-12-31T01:00:00+00:00"
COMMIT = b"9f2c4a1b8e7d6c5a4b3a291807f6e5d4c3b2a190"


def ev():
    return EvidenceRef.from_bytes(
        id="ev:1", kind="commit", source="github:example",
        data=COMMIT, captured_at=T1)


def _promote(wm, item_id, memory, at=T1):
    return wm.promote(item_id, memory, evidence=[ev()],
                      evidence_data={"ev:1": COMMIT}, at=at)


def _file_backed_pair(tmp_path):
    wm = WorkingMemory(tmp_path / "working.jsonl")
    memory = SemanticMemory(tmp_path / "semantic.jsonl")
    item = wm.add("hypothesis", "disk is slow", source="agent",
                  created_at=T0,
                  claim=("disk", "bottleneck", "slow"))
    return wm, memory, item


# ---------------------------------------------------------------- N4
def test_n4_working_symlink_swap_after_add_promote_atomic(tmp_path):
    wm, memory, item = _file_backed_pair(tmp_path)
    working_path = tmp_path / "working.jsonl"
    original = working_path.read_bytes()
    target = tmp_path / "elsewhere.jsonl"
    target.write_text("planted\n")
    working_path.unlink()
    working_path.symlink_to(target)
    with pytest.raises(ValueError, match="symlink"):
        _promote(wm, item.id, memory)
    # Semantic unchanged: no leaked trusted fact.
    assert memory.query("disk", "bottleneck") == []
    assert memory.audit_trail() == []
    assert memory.anchor() == (0, GENESIS)
    assert not (tmp_path / "semantic.jsonl").exists()
    assert target.read_text() == "planted\n"
    assert wm.get(item.id, now=T1).status == "active"
    # Operator restores the log; retry is the FIRST promotion.
    working_path.unlink()
    working_path.write_bytes(original)
    result = _promote(wm, item.id, memory)
    assert result.status == "trusted"  # not "corroborated"
    assert result.fact.id == "mem-000001"
    assert result.fact.confidence == 0.5
    assert wm.get(item.id, now=T1).reason == \
        f"promoted:{result.fact.id}"


def test_n4_working_symlink_swap_during_assert_rolls_back(tmp_path):
    # Race past the pre-flight: swap lands inside assert_fact,
    # resolution append then fails; semantic file + state must
    # roll back byte-for-byte.
    wm, memory, item = _file_backed_pair(tmp_path)
    memory.assert_fact("pkg", "version", "1.0", source="builder",
                       asserted_at=T0, evidence=[ev()],
                       evidence_data={"ev:1": COMMIT})
    semantic_path = tmp_path / "semantic.jsonl"
    semantic_before = semantic_path.read_bytes()
    os.chmod(semantic_path, 0o640)
    working_path = tmp_path / "working.jsonl"
    working_before = working_path.read_bytes()
    target = tmp_path / "elsewhere.jsonl"
    target.write_text("planted\n")
    real_assert = memory.assert_fact

    def swapping_assert(*args, **kwargs):
        working_path.unlink()
        working_path.symlink_to(target)
        return real_assert(*args, **kwargs)

    memory.assert_fact = swapping_assert
    with pytest.raises(ValueError, match="symlink"):
        _promote(wm, item.id, memory)
    del memory.assert_fact
    assert semantic_path.read_bytes() == semantic_before
    assert oct(semantic_path.stat().st_mode)[-3:] == "640"
    assert memory.query("disk", "bottleneck") == []
    assert [f.value for f in memory.query("pkg", "version")] \
        == ["1.0"]
    assert len(memory.audit_trail()) == 1
    assert wm.get(item.id, now=T1).status == "active"
    working_path.unlink()
    working_path.write_bytes(working_before)
    result = _promote(wm, item.id, memory)
    assert result.status == "trusted"
    assert result.fact.id == "mem-000002"


def test_n4_semantic_save_failure_promote_atomic(tmp_path):
    wm, memory, item = _file_backed_pair(tmp_path)

    def failing_save():
        raise OSError("disk full (simulated)")

    memory._save = failing_save
    with pytest.raises(OSError, match="disk full"):
        _promote(wm, item.id, memory)
    del memory._save
    assert memory.query("disk", "bottleneck") == []
    assert memory.audit_trail() == []
    assert not (tmp_path / "semantic.jsonl").exists()
    assert wm.get(item.id, now=T1).status == "active"
    result = _promote(wm, item.id, memory)
    assert result.status == "trusted"
    assert result.fact.id == "mem-000001"


def test_n4_semantic_symlink_swap_promote_atomic(tmp_path):
    wm, memory, item = _file_backed_pair(tmp_path)
    memory.assert_fact("pkg", "version", "1.0", source="builder",
                       asserted_at=T0, evidence=[ev()],
                       evidence_data={"ev:1": COMMIT})
    semantic_path = tmp_path / "semantic.jsonl"
    original = semantic_path.read_bytes()
    target = tmp_path / "elsewhere.jsonl"
    target.write_text("planted\n")
    semantic_path.unlink()
    semantic_path.symlink_to(target)
    with pytest.raises(ValueError, match="symlink"):
        _promote(wm, item.id, memory)
    assert target.read_text() == "planted\n"
    assert memory.query("disk", "bottleneck") == []
    assert len(memory.audit_trail()) == 1
    semantic_path.unlink()
    semantic_path.write_bytes(original)
    result = _promote(wm, item.id, memory)
    assert result.status == "trusted"
    assert result.fact.id == "mem-000002"


def test_n4_working_save_io_failure_after_assert_rolls_back(
        tmp_path):
    wm, memory, item = _file_backed_pair(tmp_path)

    def failing_save():
        raise OSError("working log unwritable (simulated)")

    wm._log._save = failing_save
    with pytest.raises(OSError, match="unwritable"):
        _promote(wm, item.id, memory)
    del wm._log._save
    assert memory.query("disk", "bottleneck") == []
    assert memory.audit_trail() == []
    assert not (tmp_path / "semantic.jsonl").exists()
    assert wm.get(item.id, now=T1).status == "active"
    result = _promote(wm, item.id, memory)
    assert result.status == "trusted"
    assert result.fact.id == "mem-000001"


def test_n4_in_memory_close_failure_rolls_back():
    wm = WorkingMemory()
    memory = SemanticMemory()
    item = wm.add("hypothesis", "disk is slow", source="agent",
                  created_at=T0,
                  claim=("disk", "bottleneck", "slow"))

    def failing_close(*args, **kwargs):
        raise RuntimeError("resolution failed (simulated)")

    wm._close = failing_close
    with pytest.raises(RuntimeError, match="resolution failed"):
        _promote(wm, item.id, memory)
    del wm._close
    assert memory.query("disk", "bottleneck") == []
    assert memory.audit_trail() == []
    assert wm.get(item.id, now=T1).status == "active"
    result = _promote(wm, item.id, memory)
    assert result.status == "trusted"
    assert result.fact.id == "mem-000001"


def test_n4_unverified_promote_attempt_still_recorded(tmp_path):
    # Rollback applies to raised promotes only: an unverified
    # (no-evidence) attempt keeps its audit record and the
    # item stays active, exactly as before.
    wm, memory, item = _file_backed_pair(tmp_path)
    result = wm.promote(item.id, memory, at=T0)
    assert result.status == "unverified"
    assert len(memory.audit_trail()) == 1
    assert wm.get(item.id, now=T0).status == "active"
    result = _promote(wm, item.id, memory)
    assert result.status == "trusted"


# ---------------------------------------------------------------- N5
def _provider(keypair, pending):
    return SolanaAnchorProvider(
        keypair, pending_state_path=pending,
        transport=lambda url, payload: {},
        sleep=lambda _s: None)


def _record(seq, sig_byte, hash_char="a"):
    return {
        "seq": seq,
        "checkpoint_hash": hash_char * 64,
        "signer_fingerprint": "b" * 64,
        "tx_signature": b58encode(bytes([sig_byte]) * 64),
        "last_valid_block_height": 1150,
        "submitted_at": time.time(),
        "cluster": "devnet",
        "genesis_hash": DEVNET_GENESIS_HASH,
    }


def _entries_on_disk(pending):
    return json.loads(pending.read_text())["entries"]


def _write_state(pending, keypair, records, legacy=False):
    entries = {}
    for record in records:
        entry = {**record,
                 "anchoring_pubkey": b58encode(keypair.public_key)}
        if legacy:
            entry.pop("submitted_at")
        entries[str(record["seq"])] = entry
    pending.write_text(canonical({
        "format": "super-zyel/anchor-pending v1" if legacy
        else "super-zyel/anchor-pending v2",
        "anchoring_pubkey": b58encode(keypair.public_key),
        "entries": entries}))


def _seeded(tmp_path):
    pending = tmp_path / "anchor-pending.json"
    keypair = KeyPair.generate()
    holder = _provider(keypair, pending)
    stealer = _provider(keypair, pending)
    rec1 = _record(1, 0x01)
    holder._persist_pending(upserts={1: rec1})
    return pending, keypair, holder, stealer, rec1


def test_n5_pause_at_replace_seam_merge_clear(tmp_path, monkeypatch):
    pending, _kp, holder, stealer, rec1 = _seeded(tmp_path)
    rec2 = _record(2, 0x02, "c")
    real_replace = os.replace
    state = {"done": False}

    def pausing_replace(src, dst):
        if not state["done"]:
            state["done"] = True
            # Holder paused at the replace seam past stale;
            # stealer persists seq2 meanwhile.
            stealer._persist_pending(upserts={2: rec2})
        return real_replace(src, dst)

    monkeypatch.setattr(os, "replace", pausing_replace)
    assert holder._clear_pending(
        1, tx_signature=rec1["tx_signature"]) is True
    monkeypatch.undo()
    entries = _entries_on_disk(pending)
    assert set(entries) == {"2"}  # seq2 not erased, seq1 cleared
    assert entries["2"]["tx_signature"] == rec2["tx_signature"]
    assert oct(pending.stat().st_mode)[-3:] == "600"
    assert [p.name for p in tmp_path.iterdir()] == [pending.name]


def test_n5_pause_at_link_seam_merge_clear(tmp_path, monkeypatch):
    pending, _kp, holder, stealer, rec1 = _seeded(tmp_path)
    rec2 = _record(2, 0x02, "c")
    real_link = os.link
    state = {"done": False}

    def pausing_link(src, dst):
        if not state["done"]:
            state["done"] = True
            stealer._persist_pending(upserts={2: rec2})
        return real_link(src, dst)

    monkeypatch.setattr(os, "link", pausing_link)
    assert holder._clear_pending(
        1, tx_signature=rec1["tx_signature"]) is True
    monkeypatch.undo()
    entries = _entries_on_disk(pending)
    assert set(entries) == {"2"}
    assert entries["2"]["tx_signature"] == rec2["tx_signature"]
    assert [p.name for p in tmp_path.iterdir()] == [pending.name]


def test_n5_pause_at_rename_seam_merge_clear(tmp_path, monkeypatch):
    pending, _kp, holder, stealer, rec1 = _seeded(tmp_path)
    rec2 = _record(2, 0x02, "c")
    real_rename = os.rename
    state = {"done": False}

    def pausing_rename(src, dst):
        result = real_rename(src, dst)
        if not state["done"] and ".claim-" in str(dst):
            state["done"] = True
            # Live file already renamed aside; stealer merges
            # over the union (claim included) and installs.
            stealer._persist_pending(upserts={2: rec2})
        return result

    monkeypatch.setattr(os, "rename", pausing_rename)
    assert holder._clear_pending(
        1, tx_signature=rec1["tx_signature"]) is True
    monkeypatch.undo()
    entries = _entries_on_disk(pending)
    assert set(entries) == {"2"}
    assert entries["2"]["tx_signature"] == rec2["tx_signature"]
    assert [p.name for p in tmp_path.iterdir()] == [pending.name]


def test_n5_direct_writer_at_link_seam_not_clobbered(
        tmp_path, monkeypatch):
    # A writer that does not speak the claim protocol drops a
    # fresh live file (seq2 only) into the rename window.
    pending, keypair, holder, _stealer, rec1 = _seeded(tmp_path)
    rec2 = _record(2, 0x02, "c")
    real_link = os.link
    state = {"done": False}

    def pausing_link(src, dst):
        if not state["done"]:
            state["done"] = True
            _write_state(pending, keypair, [rec2])
        return real_link(src, dst)

    monkeypatch.setattr(os, "link", pausing_link)
    assert holder._clear_pending(
        1, tx_signature=rec1["tx_signature"]) is True
    monkeypatch.undo()
    entries = _entries_on_disk(pending)
    assert set(entries) == {"2"}
    assert entries["2"]["tx_signature"] == rec2["tx_signature"]


def test_n5_clear_vs_clear_pause_no_resurrection(
        tmp_path, monkeypatch):
    pending, _kp, holder, stealer, rec1 = _seeded(tmp_path)
    rec2 = _record(2, 0x02, "c")
    holder._persist_pending(upserts={2: rec2})
    real_replace = os.replace
    state = {"done": False}

    def pausing_replace(src, dst):
        if not state["done"]:
            state["done"] = True
            stealer._clear_pending(
                2, tx_signature=rec2["tx_signature"])
        return real_replace(src, dst)

    monkeypatch.setattr(os, "replace", pausing_replace)
    assert holder._clear_pending(
        1, tx_signature=rec1["tx_signature"]) is True
    monkeypatch.undo()
    # Both removals applied; neither entry resurrects via a
    # leftover claim.
    assert _entries_on_disk(pending) == {}
    assert [p.name for p in tmp_path.iterdir()] == [pending.name]


def test_n5_upsert_pause_preserves_all_entries(
        tmp_path, monkeypatch):
    pending, _kp, holder, stealer, _rec1 = _seeded(tmp_path)
    rec2 = _record(2, 0x02, "c")
    rec3 = _record(3, 0x03, "d")
    real_replace = os.replace
    state = {"done": False}

    def pausing_replace(src, dst):
        if not state["done"]:
            state["done"] = True
            stealer._persist_pending(upserts={2: rec2})
        return real_replace(src, dst)

    monkeypatch.setattr(os, "replace", pausing_replace)
    holder._persist_pending(upserts={3: rec3})
    monkeypatch.undo()
    assert set(_entries_on_disk(pending)) == {"1", "2", "3"}


def test_n5_conflicting_upsert_during_pause_refused_not_clobbered(
        tmp_path, monkeypatch):
    pending, _kp, holder, stealer, _rec1 = _seeded(tmp_path)
    ours = _record(2, 0x02, "c")
    theirs = _record(2, 0x09, "e")
    real_replace = os.replace
    state = {"done": False}

    def pausing_replace(src, dst):
        if not state["done"]:
            state["done"] = True
            stealer._persist_pending(upserts={2: theirs})
        return real_replace(src, dst)

    monkeypatch.setattr(os, "replace", pausing_replace)
    with pytest.raises(SolanaAnchorError, match="conflicting"):
        holder._persist_pending(upserts={2: ours})
    monkeypatch.undo()
    entries = _entries_on_disk(pending)
    assert set(entries) == {"1", "2"}
    assert entries["2"]["tx_signature"] == theirs["tx_signature"]


def test_n5_crash_claim_leftover_union_read_and_cleaned(tmp_path):
    pending, _kp, holder, _stealer, rec1 = _seeded(tmp_path)
    rec2 = _record(2, 0x02, "c")
    holder._persist_pending(upserts={2: rec2})
    # Crash after rename-aside, before install: live file gone,
    # entries only in the claim file.
    claim = tmp_path / f".{pending.name}.claim-deadbeef"
    os.rename(pending, claim)
    assert not pending.exists()
    _raw, entries = holder._read_pending_entries()
    assert set(entries) == {1, 2}  # never "nothing pending"
    assert holder._clear_pending(
        1, tx_signature=rec1["tx_signature"]) is True
    assert set(_entries_on_disk(pending)) == {"2"}
    assert [p.name for p in tmp_path.iterdir()] == [pending.name]


def test_n5_corrupt_or_symlink_claim_refused(tmp_path):
    pending, _kp, holder, _stealer, rec1 = _seeded(tmp_path)
    before = pending.read_bytes()
    claim = tmp_path / f".{pending.name}.claim-cafe"
    claim.write_text("{not json")
    with pytest.raises(SolanaAnchorError, match="pending"):
        holder._clear_pending(
            1, tx_signature=rec1["tx_signature"])
    assert pending.read_bytes() == before
    claim.unlink()
    claim.symlink_to(pending)
    with pytest.raises(SolanaAnchorError, match="claim"):
        holder._clear_pending(
            1, tx_signature=rec1["tx_signature"])
    assert pending.read_bytes() == before


def test_n5_corrupt_or_symlink_live_file_refused(tmp_path):
    pending, _kp, holder, _stealer, rec1 = _seeded(tmp_path)
    pending.write_text("{not json")
    with pytest.raises(SolanaAnchorError, match="pending"):
        holder._clear_pending(
            1, tx_signature=rec1["tx_signature"])
    assert pending.read_text() == "{not json"
    target = tmp_path / "elsewhere.json"
    target.write_text("planted")
    pending.unlink()
    pending.symlink_to(target)
    with pytest.raises(SolanaAnchorError, match="symlink"):
        holder._clear_pending(
            1, tx_signature=rec1["tx_signature"])
    assert target.read_text() == "planted"


def test_n5_legacy_entry_preserved_through_merge(tmp_path):
    pending = tmp_path / "anchor-pending.json"
    keypair = KeyPair.generate()
    holder = _provider(keypair, pending)
    rec1, rec2 = _record(1, 0x01), _record(2, 0x02, "c")
    _write_state(pending, keypair, [rec1, rec2], legacy=True)
    assert holder._clear_pending(
        1, tx_signature=rec1["tx_signature"]) is True
    state = json.loads(pending.read_text())
    assert state["format"] == "super-zyel/anchor-pending v3"
    assert set(state["entries"]) == {"2"}
    assert state["entries"]["2"]["submitted_at"] > 0
    assert oct(pending.stat().st_mode)[-3:] == "600"


def test_n5_lock_loss_after_rename_aside_restores(tmp_path):
    pending, _kp, holder, _stealer, rec1 = _seeded(tmp_path)
    rec2 = _record(2, 0x02, "c")
    holder._persist_pending(upserts={2: rec2})
    handle = holder._acquire_file_lock()
    holder._active_lock_handle = handle
    checks = {"n": 0}

    def losing_ownership(_handle):
        checks["n"] += 1
        return checks["n"] < 3  # lost at post-rename check

    holder._lock_ownership_valid = losing_ownership
    try:
        assert holder._clear_pending(
            1, tx_signature=rec1["tx_signature"]) is False
    finally:
        holder._active_lock_handle = None
        del holder._lock_ownership_valid
        holder._release_file_lock(handle)
    # Nothing installed, claimed file restored, no leftovers.
    assert set(_entries_on_disk(pending)) == {"1", "2"}
    assert [p.name for p in tmp_path.iterdir()] == [pending.name]


def test_n5_repeated_contention_fails_closed_without_loss(
        tmp_path, monkeypatch):
    pending, keypair, holder, _stealer, rec1 = _seeded(tmp_path)
    rec9 = _record(9, 0x09, "f")

    def always_occupied(src, dst):
        _write_state(pending, keypair, [rec9])
        raise FileExistsError("occupied (simulated)")

    monkeypatch.setattr(os, "link", always_occupied)
    with pytest.raises(SolanaAnchorError, match="kept changing"):
        holder._clear_pending(
            1, tx_signature=rec1["tx_signature"])
    monkeypatch.undo()
    # No entry lost: seq9 live, seq1 still union-readable in a
    # claim; a later merge incorporates and cleans both.
    _raw, entries = holder._read_pending_entries()
    assert set(entries) == {1, 9}
    assert holder._clear_pending(
        1, tx_signature=rec1["tx_signature"]) is True
    assert set(_entries_on_disk(pending)) == {"9"}
    assert [p.name for p in tmp_path.iterdir()] == [pending.name]
