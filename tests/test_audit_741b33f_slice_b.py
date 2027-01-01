"""Audit 741b33f slice B regressions B1/B3/B6/B8/B9 (+B10).

B1 cross-partition intersection differencing: marginals all
above floor, source x kind intersection n=1 -- every score
aggregate must suppress.
B3 fact resolution timestamp bound to the determining event;
future created/resolved timestamps refuse for every kind.
B6 promote rollback must not clobber a concurrent writer's
fact/item, in memory or on disk; dependent concurrent records
refuse rollback loudly instead of being deleted.
B8 pending removal must not resurrect through a stale claim
(tombstones), and success is not claimed while claim cleanup
is outstanding.
B9 concurrent pending writers must not error or lose entries.
B10 rollback never writes/unlinks through a symlinked parent.
"""
import json
import os
import threading
import time

import pytest

from evidence_runtime.calibration import CalibrationStore
from evidence_runtime.memory import SemanticMemory
from evidence_runtime.schema import EvidenceRef, canonical
from evidence_runtime.solana_anchor import (
    DEVNET_GENESIS_HASH, KeyPair, SolanaAnchorError,
    SolanaAnchorProvider, b58encode)
from evidence_runtime.working_memory import WorkingMemory

T0 = "2026-12-31T00:00:00+00:00"
T1 = "2026-12-31T01:00:00+00:00"
T2 = "2026-12-31T02:00:00+00:00"
T3 = "2026-12-31T03:00:00+00:00"
T4 = "2026-12-31T04:00:00+00:00"
COMMIT = b"9f2c4a1b8e7d6c5a4b3a291807f6e5d4c3b2a190"
REPORT = b'{"passed": 10, "failed": 0, "total": 10}'


def ev(eid="ev:1", kind="commit", blob=COMMIT):
    return EvidenceRef.from_bytes(
        id=eid, kind=kind, source="github:example", data=blob,
        captured_at=T1)


# ---------------------------------------------------------------- B1
def _seed_calibration(store, cells):
    """cells: (source, kind, count, outcome[, confidence])."""
    pending = []
    i = 0
    for cell in cells:
        source, kind, count, outcome = cell[:4]
        confidence = cell[4] if len(cell) > 4 else 0.55
        for _ in range(count):
            pred = store.register_prediction(
                f"event {i}", confidence, source=source,
                kind=kind, created_at=T0)
            pending.append((pred.id, outcome, i))
            i += 1
    for pred_id, outcome, i in pending:
        result = store.resolve(
            pred_id, outcome, source="resolver",
            evidence=[ev(f"ev:{i}", "test_report", REPORT)],
            evidence_data={f"ev:{i}": REPORT},
            resolved_at=T1)
        assert result.status == "resolved"


def test_b1_intersection_below_floor_suppresses_all_scores():
    store = CalibrationStore()
    # Every marginal is n=40 (alice/bob, verdict/forecast,
    # single bin n=80) but alice x verdict and bob x forecast
    # intersections hold a single outcome each: the marginals
    # jointly recover those cells' Brier exactly.
    _seed_calibration(store, [
        ("alice", "verdict", 1, True),
        ("alice", "forecast", 39, False),
        ("bob", "verdict", 39, True),
        ("bob", "forecast", 1, False),
    ])
    report = store.report()
    assert report.by_source["alice"]["resolved"] == 40
    assert report.by_source["bob"]["resolved"] == 40
    assert report.by_kind["verdict"]["resolved"] == 40
    assert report.by_kind["forecast"]["resolved"] == 40
    assert report.status == "SUPPRESSED_DIFFERENCING_RISK"
    assert report.brier is None and report.ece is None
    for group in list(report.by_source.values()) \
            + list(report.by_kind.values()):
        assert group["brier"] is None and group["ece"] is None
    for b in report.bins:
        assert b["mean_predicted"] is None
        assert b["observed_frequency"] is None
    assert all(b["suggested_confidence"] is None
               for b in report.suggestion["bins"])


def test_b1_boundary_confidence_bin_assignment():
    # 0.3 sits in released bin 3 (0.3 <= c < 0.4) even though
    # int(0.3 * 10) == 2: the finest-cell check must use the
    # released binning or this n=1 bin-2 cell slips through.
    store = CalibrationStore()
    _seed_calibration(store, [
        ("alice", "verdict", 19, True, 0.3),
        ("alice", "verdict", 1, True, 0.25),
        ("alice", "forecast", 20, False, 0.35),
        ("bob", "verdict", 20, True, 0.35),
        ("bob", "forecast", 20, False, 0.35),
    ])
    report = store.report()
    assert report.status == "SUPPRESSED_DIFFERENCING_RISK"
    assert report.brier is None


def test_b1_all_intersections_above_floor_still_releases():
    store = CalibrationStore()
    _seed_calibration(store, [
        ("alice", "verdict", 20, True),
        ("alice", "forecast", 20, False),
        ("bob", "verdict", 20, True),
        ("bob", "forecast", 20, False),
    ])
    report = store.report()
    assert report.status == "CALIBRATED"
    assert report.brier is not None
    assert report.by_source["alice"]["brier"] is not None


# ---------------------------------------------------------------- B3
def _fact(memory, at=T0):
    result = memory.assert_fact(
        "pkg", "version", "1.0", source="builder",
        asserted_at=at, evidence=[ev()],
        evidence_data={"ev:1": COMMIT})
    return result.fact


def test_b3_fact_resolve_bound_to_determining_event():
    memory, store = SemanticMemory(), CalibrationStore()
    fact = _fact(memory)
    pred = store.register_fact_prediction(fact, memory,
                                          created_at=T1)
    memory.assert_fact(
        "pkg", "version", "2.0", source="builder",
        asserted_at=T3, supersedes=fact.id, reason="released",
        evidence=[ev("ev:z")], evidence_data={"ev:z": COMMIT})
    assert memory.get(fact.id).status == "superseded"
    # resolved_at before the supersede that decided the
    # outcome: backdated knowledge, refused.
    with pytest.raises(ValueError, match="predates"):
        store.resolve_fact_prediction(
            pred.id, memory, source="resolver",
            evidence=[ev("ev:r", "test_report", REPORT)],
            evidence_data={"ev:r": REPORT}, resolved_at=T2)
    # Year 2999: future resolution refused.
    with pytest.raises(ValueError, match="future"):
        store.resolve_fact_prediction(
            pred.id, memory, source="resolver",
            evidence=[ev("ev:r", "test_report", REPORT)],
            evidence_data={"ev:r": REPORT},
            resolved_at="2999-01-01T00:00:00+00:00")
    assert store.get(pred.id).status == "unresolved"
    result = store.resolve_fact_prediction(
        pred.id, memory, source="resolver",
        evidence=[ev("ev:r2", "test_report", REPORT)],
        evidence_data={"ev:r2": REPORT}, resolved_at=T4)
    assert result.status == "resolved" and result.outcome is False


def test_b3_future_timestamps_refused_generic_kind():
    store = CalibrationStore()
    with pytest.raises(ValueError, match="future"):
        store.register_prediction(
            "event", 0.5, source="alice",
            created_at="2999-01-01T00:00:00+00:00")
    pred = store.register_prediction(
        "event", 0.5, source="alice", created_at=T0)
    with pytest.raises(ValueError, match="future"):
        store.resolve(
            pred.id, True, source="resolver",
            evidence=[ev("ev:r", "test_report", REPORT)],
            evidence_data={"ev:r": REPORT},
            resolved_at="2999-01-01T00:00:00+00:00")
    assert store.get(pred.id).status == "unresolved"


# ---------------------------------------------------------------- B6
def _file_pair(tmp_path):
    wm = WorkingMemory(tmp_path / "working.jsonl")
    memory = SemanticMemory(tmp_path / "semantic.jsonl")
    item = wm.add("hypothesis", "disk is slow", source="agent",
                  created_at=T0,
                  claim=("disk", "bottleneck", "slow"))
    return wm, memory, item


def _promote(wm, item_id, memory, at=T1):
    return wm.promote(item_id, memory, evidence=[ev()],
                      evidence_data={"ev:1": COMMIT}, at=at)


def _assert_legit(memory, at=T2):
    return memory.assert_fact(
        "pkg", "version", "1.0", source="builder",
        asserted_at=at, evidence=[ev("ev:legit")],
        evidence_data={"ev:legit": COMMIT})


def test_b6_rollback_preserves_concurrent_fact_same_object(tmp_path):
    wm, memory, item = _file_pair(tmp_path)

    def close_with_concurrent(*args, **kwargs):
        _assert_legit(memory)
        raise RuntimeError("resolution failed (simulated)")

    wm._close = close_with_concurrent
    with pytest.raises(RuntimeError, match="resolution failed"):
        _promote(wm, item.id, memory)
    del wm._close
    # Concurrent fact survives in memory and on disk; the
    # promoted fact is gone from both; item stays active.
    assert [f.value for f in memory.query("pkg", "version")] \
        == ["1.0"]
    assert memory.query("disk", "bottleneck") == []
    reloaded = SemanticMemory(tmp_path / "semantic.jsonl")
    assert [f.value for f in reloaded.query("pkg", "version")] \
        == ["1.0"]
    assert reloaded.query("disk", "bottleneck") == []
    assert reloaded.verify_chain()
    assert wm.get(item.id, now=T2).status == "active"
    # Retry is the first promotion, not corroboration.
    result = _promote(wm, item.id, memory, at=T3)
    assert result.status == "trusted"


def test_b6_rollback_preserves_concurrent_fact_other_instance(
        tmp_path):
    wm, memory, item = _file_pair(tmp_path)
    other = SemanticMemory(tmp_path / "semantic.jsonl")

    def close_with_concurrent(*args, **kwargs):
        _assert_legit(other)
        raise RuntimeError("resolution failed (simulated)")

    wm._close = close_with_concurrent
    with pytest.raises(RuntimeError, match="resolution failed"):
        _promote(wm, item.id, memory)
    del wm._close
    assert [f.value for f in memory.query("pkg", "version")] \
        == ["1.0"]
    assert memory.query("disk", "bottleneck") == []
    reloaded = SemanticMemory(tmp_path / "semantic.jsonl")
    assert [f.value for f in reloaded.query("pkg", "version")] \
        == ["1.0"]
    assert reloaded.query("disk", "bottleneck") == []
    assert reloaded.verify_chain()


def test_b6_rollback_preserves_concurrent_working_item(tmp_path):
    wm, memory, item = _file_pair(tmp_path)

    def close_with_concurrent(*args, **kwargs):
        wm.add("goal", "concurrent goal", source="op",
               created_at=T2)
        raise RuntimeError("resolution failed (simulated)")

    wm._close = close_with_concurrent
    with pytest.raises(RuntimeError, match="resolution failed"):
        _promote(wm, item.id, memory)
    del wm._close
    contents = [i.content for i in wm.snapshot(now=T2)]
    assert "concurrent goal" in contents
    assert wm.get(item.id, now=T2).status == "active"
    assert memory.query("disk", "bottleneck") == []
    reloaded = WorkingMemory(tmp_path / "working.jsonl")
    assert "concurrent goal" in \
        [i.content for i in reloaded.snapshot(now=T2)]
    assert reloaded.verify_chain()


def test_b6_dependent_concurrent_record_refuses_rollback_loudly(
        tmp_path):
    wm, memory, item = _file_pair(tmp_path)

    def close_with_dependent(*args, **kwargs):
        # Corroborates the promoted fact itself: excising the
        # promote record would orphan this record, so rollback
        # must refuse loudly and delete neither.
        memory.assert_fact(
            "disk", "bottleneck", "slow", source="other",
            asserted_at=T2, evidence=[ev("ev:corr")],
            evidence_data={"ev:corr": COMMIT})
        raise RuntimeError("resolution failed (simulated)")

    wm._close = close_with_dependent
    with pytest.raises(ValueError, match="rollback also failed"):
        _promote(wm, item.id, memory)
    del wm._close
    assert len(memory.audit_trail()) == 2
    reloaded = SemanticMemory(tmp_path / "semantic.jsonl")
    assert len(reloaded.audit_trail()) == 2
    assert reloaded.verify_chain()


def test_b6_concurrent_thread_writer_lands_after_promote(tmp_path):
    wm, memory, item = _file_pair(tmp_path)
    entered = threading.Event()
    release = threading.Event()

    def pausing_close(*args, **kwargs):
        entered.set()
        assert release.wait(timeout=10)
        raise RuntimeError("resolution failed (simulated)")

    wm._close = pausing_close
    outcome = {}

    def run_promote():
        try:
            _promote(wm, item.id, memory)
        except BaseException as exc:  # noqa: BLE001
            outcome["promote"] = exc

    def run_assert():
        outcome["assert"] = _assert_legit(memory)

    promote_thread = threading.Thread(target=run_promote)
    promote_thread.start()
    assert entered.wait(timeout=10)
    assert_thread = threading.Thread(target=run_assert)
    assert_thread.start()
    # The semantic lock is held across promote: the writer
    # cannot land inside the rollback window.
    assert_thread.join(timeout=0.3)
    assert assert_thread.is_alive()
    release.set()
    promote_thread.join(timeout=10)
    assert_thread.join(timeout=10)
    del wm._close
    assert isinstance(outcome["promote"], RuntimeError)
    assert [f.value for f in memory.query("pkg", "version")] \
        == ["1.0"]
    assert memory.query("disk", "bottleneck") == []


def test_b6_stale_instance_assert_does_not_clobber(tmp_path):
    path = tmp_path / "semantic.jsonl"
    mem1 = SemanticMemory(path)
    mem2 = SemanticMemory(path)
    mem1.assert_fact("a", "is", "1", source="s1", asserted_at=T0,
                     evidence=[ev("ev:a")],
                     evidence_data={"ev:a": COMMIT})
    # mem2's snapshot predates mem1's fact; its whole-file
    # save must incorporate, not erase, that fact.
    mem2.assert_fact("b", "is", "2", source="s2", asserted_at=T1,
                     evidence=[ev("ev:b")],
                     evidence_data={"ev:b": COMMIT})
    mem1.assert_fact("c", "is", "3", source="s1", asserted_at=T2,
                     evidence=[ev("ev:c")],
                     evidence_data={"ev:c": COMMIT})
    reloaded = SemanticMemory(path)
    assert sorted(f.subject for f in reloaded.query()) == \
        ["a", "b", "c"]
    assert reloaded.verify_chain()


def test_b10_rollback_refuses_symlinked_parent(tmp_path):
    sem_dir = tmp_path / "sem"
    sem_dir.mkdir()
    wm = WorkingMemory(tmp_path / "working.jsonl")
    memory = SemanticMemory(sem_dir / "semantic.jsonl")
    _assert_legit(memory, at=T0)
    planted = tmp_path / "planted"
    planted.mkdir()
    sentinel = (sem_dir / "semantic.jsonl").read_bytes()
    (planted / "semantic.jsonl").write_bytes(sentinel)
    item = wm.add("hypothesis", "disk is slow", source="agent",
                  created_at=T0,
                  claim=("disk", "bottleneck", "slow"))

    def close_with_parent_swap(*args, **kwargs):
        os.rename(sem_dir, tmp_path / "sem-real")
        os.symlink(planted, sem_dir)
        raise RuntimeError("resolution failed (simulated)")

    wm._close = close_with_parent_swap
    with pytest.raises(ValueError, match="symlinked dir"):
        _promote(wm, item.id, memory)
    del wm._close
    # Nothing written through the planted parent.
    assert (planted / "semantic.jsonl").read_bytes() == sentinel
    assert memory.query("disk", "bottleneck") == []


# ------------------------------------------------------------- B8/B9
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


def _seeded(tmp_path):
    pending = tmp_path / "anchor-pending.json"
    keypair = KeyPair.generate()
    holder = _provider(keypair, pending)
    stealer = _provider(keypair, pending)
    rec1 = _record(1, 0x01)
    holder._persist_pending(upserts={1: rec1})
    return pending, keypair, holder, stealer, rec1


def test_b8_clear_vs_upsert_at_unlink_seam_no_resurrection(
        tmp_path, monkeypatch):
    pending, _kp, holder, stealer, rec1 = _seeded(tmp_path)
    rec2 = _record(2, 0x02, "c")
    real_unlink = os.unlink
    state = {"done": False}

    def pausing_unlink(path, *args, **kwargs):
        if not state["done"] and ".claim-" in str(path):
            state["done"] = True
            # Holder installed the cleared state but has not
            # unlinked the claim carrying seq1 yet; stealer
            # union-reads live + claim and upserts seq2. The
            # tombstone must keep seq1 cleared.
            stealer._persist_pending(upserts={2: rec2})
        return real_unlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "unlink", pausing_unlink)
    assert holder._clear_pending(
        1, tx_signature=rec1["tx_signature"]) is True
    monkeypatch.undo()
    assert set(_entries_on_disk(pending)) == {"2"}
    _raw, entries = holder._read_pending_entries()
    assert set(entries) == {2}
    assert [p.name for p in tmp_path.iterdir()] == [pending.name]


def test_b8_stale_claim_after_clear_suppressed_by_tombstone(
        tmp_path):
    pending, _kp, holder, _stealer, rec1 = _seeded(tmp_path)
    stale = pending.read_bytes()
    assert holder._clear_pending(
        1, tx_signature=rec1["tx_signature"]) is True
    assert _entries_on_disk(pending) == {}
    # A stale claim carrying the cleared entry reappears
    # (crash leftover / failed unlink): union read must not
    # resurrect it, and the next merge cleans it.
    claim = tmp_path / f".{pending.name}.claim-cafe"
    claim.write_bytes(stale)
    _raw, entries = holder._read_pending_entries()
    assert entries == {}
    holder._persist_pending(upserts={2: _record(2, 0x02, "c")})
    assert set(_entries_on_disk(pending)) == {"2"}
    assert [p.name for p in tmp_path.iterdir()] == [pending.name]


def test_b8_claim_unlink_failure_retries_not_false_success(
        tmp_path, monkeypatch):
    pending, _kp, holder, _stealer, rec1 = _seeded(tmp_path)
    real_unlink = os.unlink
    state = {"failures": 0}

    def flaky_unlink(path, *args, **kwargs):
        if ".claim-" in str(path) and state["failures"] < 3:
            state["failures"] += 1
            raise OSError("unlink failed (simulated)")
        return real_unlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "unlink", flaky_unlink)
    assert holder._clear_pending(
        1, tx_signature=rec1["tx_signature"]) is True
    monkeypatch.undo()
    assert _entries_on_disk(pending) == {}
    assert [p.name for p in tmp_path.iterdir()] == [pending.name]


def test_b8_claim_unlink_always_failing_raises_not_true(
        tmp_path, monkeypatch):
    pending, _kp, holder, _stealer, rec1 = _seeded(tmp_path)
    real_unlink = os.unlink

    def failing_unlink(path, *args, **kwargs):
        if ".claim-" in str(path):
            raise OSError("unlink failed (simulated)")
        return real_unlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "unlink", failing_unlink)
    with pytest.raises(SolanaAnchorError, match="kept changing"):
        holder._clear_pending(
            1, tx_signature=rec1["tx_signature"])
    monkeypatch.undo()
    # Cleared in the live file and tombstone-suppressed in
    # the union read: the leftover claim does not resurrect
    # the entry, and _clear_pending never claimed success.
    assert _entries_on_disk(pending) == {}
    _raw, entries = holder._read_pending_entries()
    assert entries == {}


def test_b9_eight_concurrent_writers_no_errors_no_loss(tmp_path):
    for round_no in range(3):
        pending = tmp_path / f"pending-{round_no}.json"
        keypair = KeyPair.generate()
        providers = [_provider(keypair, pending)
                     for _ in range(8)]
        barrier = threading.Barrier(8)
        errors = []

        def write(seq):
            try:
                barrier.wait(timeout=10)
                providers[seq - 1]._persist_pending(
                    upserts={seq: _record(seq, seq,
                                          "abcdef12"[seq - 1])})
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=write, args=(seq,))
                   for seq in range(1, 9)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        assert errors == []
        assert set(_entries_on_disk(pending)) == \
            {str(seq) for seq in range(1, 9)}


def test_b9_union_read_vanishing_claim_retries(tmp_path,
                                              monkeypatch):
    pending, _kp, holder, _stealer, rec1 = _seeded(tmp_path)
    claim = tmp_path / f".{pending.name}.claim-cafe"
    claim.write_bytes(pending.read_bytes())
    real_read_bytes = type(pending).read_bytes
    state = {"vanished": False}

    def vanishing_read_bytes(self):
        if self == claim and not state["vanished"]:
            state["vanished"] = True
            raise FileNotFoundError("vanished (simulated)")
        return real_read_bytes(self)

    monkeypatch.setattr(type(pending), "read_bytes",
                        vanishing_read_bytes)
    _raw, entries = holder._read_pending_entries()
    monkeypatch.undo()
    assert set(entries) == {1}
    assert entries[1]["tx_signature"] == rec1["tx_signature"]
