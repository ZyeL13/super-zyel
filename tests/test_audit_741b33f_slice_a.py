"""Audit 741b33f slice A regressions (A1-A10): flock fencing,
derived baseline, durable mint, poison bound, passthrough
idempotence, byte-cap reservation, fetch status, predecessor
identity binding, config contract."""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from evidence_runtime._eventlog import EventLog
from evidence_runtime.cadence import (CadencePolicy, CadenceRunner,
                                      _TickLock)
from evidence_runtime.checkpoint import (checkpoint_workspace,
                                         collect_workspace_stores,
                                         load_checkpoint)
from evidence_runtime.identity import KeyPair
from evidence_runtime.schema import GENESIS, canonical, sha256_hex

BASE = datetime(2027, 1, 1, tzinfo=timezone.utc)


def at(seconds):
    return BASE + timedelta(seconds=seconds)


def write_receipts(root: Path, count: int) -> None:
    records, prev = [], GENESIS
    for i in range(1, count + 1):
        rec = {"seq": i, "store": "receipts", "note": f"claim {i}",
               "recorded_at": BASE.isoformat(), "prev_hash": prev}
        rec["hash"] = sha256_hex(canonical(rec))
        records.append(rec)
        prev = rec["hash"]
    (root / "receipts.jsonl").write_text(
        "".join(json.dumps(r, sort_keys=True) + "\n"
                for r in records))


class MockAnchor:
    def __init__(self):
        self.calls = []

    def publish(self, checkpoint):
        self.calls.append(checkpoint["seq"])
        return checkpoint["hash"]


def rehash(records):
    prev = GENESIS
    out = []
    for i, record in enumerate(records, start=1):
        record = dict(record)
        record["seq"] = i
        record["prev_hash"] = prev
        body = {k: v for k, v in record.items() if k != "hash"}
        record["hash"] = sha256_hex(canonical(body))
        prev = record["hash"]
        out.append(record)
    return out


def test_a1_eventlog_append_rebases_never_clobbers(tmp_path):
    path = tmp_path / "log.jsonl"
    replay = lambda records: None  # noqa: E731
    first = EventLog(path, label="t", replay=replay)
    second = EventLog(path, label="t", replay=replay)
    first.append({"type": "x", "n": 1})
    # Second writer's snapshot is stale; its append rebases onto
    # the first writer's record instead of erasing it.
    second.append({"type": "x", "n": 2})
    fresh = EventLog(path, label="t", replay=replay)
    assert [r["n"] for r in fresh.records] == [1, 2]


def test_a1_lock_loss_aborts_append(tmp_path):
    write_receipts(tmp_path, 1)
    lock_path = tmp_path / "cadence-state.jsonl.lock"

    class Saboteur(MockAnchor):
        def publish(self, checkpoint):
            # Successor replaces the lock path mid-publish.
            lock_path.rename(tmp_path / "stolen.lock")
            lock_path.write_text(canonical(
                {"token": "successor", "pid": 1,
                 "acquired_at": at(0).isoformat()}))
            return super().publish(checkpoint)

    r = CadenceRunner(
        tmp_path, CadencePolicy(every_n_records=1, anchor=True),
        anchor_provider=Saboteur())
    with pytest.raises(ValueError, match="lock lost"):
        r.tick(at(0))
    # Creation event durable, result not clobbered over successor.
    outcomes = [h["outcome"] for h in r.run_history()]
    assert outcomes == ["checkpointed"]


def test_a3_forged_state_baseline_and_created_ignored(tmp_path):
    write_receipts(tmp_path, 2)
    r = CadenceRunner(tmp_path, CadencePolicy(every_n_records=2))
    assert r.tick(at(0)).checkpoint_seq == 1
    # Forge unsigned state: baseline length 999 (suppress growth)
    # and created_at +3650d (wedge time), rehashed chain.
    records = r.run_history()
    for record in records:
        for commit in record["stores"].values():
            if not commit["absent"]:
                commit["length"] = 999
        record["checkpoint_created_at"] = at(3650 * 86400).isoformat()
    forged = rehash(records)
    (tmp_path / "cadence-state.jsonl").write_text(
        "".join(json.dumps(x, sort_keys=True) + "\n" for x in forged))
    write_receipts(tmp_path, 4)  # real growth 2 vs file baseline
    result = CadenceRunner(
        tmp_path, CadencePolicy(every_n_records=2)).tick(at(10))
    assert result.checkpoint_seq == 2
    assert "baseline derived from the file" in result.detail


def test_a4_mint_result_append_failure_no_republish(tmp_path,
                                                     monkeypatch):
    write_receipts(tmp_path, 1)

    class FetchAnchor:
        def __init__(self):
            self.calls = []
            self.anchored = {}

        def publish_record(self, checkpoint):
            self.calls.append(checkpoint["seq"])
            self.anchored[checkpoint["seq"]] = checkpoint["hash"]
            return {"seq": checkpoint["seq"],
                    "checkpoint_hash": checkpoint["hash"],
                    "status": "anchored"}

        def fetch_record(self, seq):
            if seq not in self.anchored:
                return None
            return {"seq": seq,
                    "checkpoint_hash": self.anchored[seq],
                    "status": "anchored"}

    provider = FetchAnchor()
    r = CadenceRunner(
        tmp_path, CadencePolicy(every_n_records=1, anchor=True),
        anchor_provider=provider)
    real_append = EventLog.append
    failed = []

    def flaky_append(self, body):
        if body.get("outcome") in ("anchor_retry",
                                   "anchor_retry_failed") \
                and not failed:
            failed.append(True)
            raise OSError("disk seam")
        return real_append(self, body)

    monkeypatch.setattr(EventLog, "append", flaky_append)
    with pytest.raises(OSError):
        r.tick(at(0))
    monkeypatch.undo()
    assert provider.calls == [1]
    # Creation durable; next tick fetch-confirms, no republish.
    result = CadenceRunner(
        tmp_path, CadencePolicy(every_n_records=1, anchor=True),
        anchor_provider=provider).tick(at(10))
    assert provider.calls == [1]
    assert result.outcome in ("skipped", "anchor_retry")


def test_a5_submitted_unconfirmed_poison_bounded(tmp_path):
    write_receipts(tmp_path, 1)

    class Submitted:
        def __init__(self):
            self.calls = []

        def publish_record(self, checkpoint):
            self.calls.append(checkpoint["seq"])
            return {"seq": checkpoint["seq"],
                    "checkpoint_hash": checkpoint["hash"],
                    "status": "submitted-unconfirmed"}

    provider = Submitted()
    policy = CadencePolicy(every_n_records=1, anchor=True,
                           max_anchor_attempts=3)
    r = CadenceRunner(tmp_path, policy, anchor_provider=provider)
    result = None
    for i in range(6):
        result = r.tick(at(i * 10))
    assert provider.calls == [1, 1, 1]
    assert 1 in result.exhausted_anchor_seqs


def test_a6_passthrough_config_idempotent(tmp_path):
    write_receipts(tmp_path, 3)
    operator = KeyPair.generate()
    policy = CadencePolicy(every_n_records=3)
    r = CadenceRunner(
        tmp_path, policy, signer_keypair=operator,
        signer_id="operator",
        expected_stores=("receipts", "memory"))
    assert r.tick(at(0)).checkpoint_seq == 1
    # Persistent cron config: retire + rotation stay configured
    # for every later due tick; both must keep minting.
    new_signer = KeyPair.generate()
    write_receipts(tmp_path, 6)
    cfg = dict(signer_keypair=new_signer, signer_id="operator",
               expected_stores=("receipts",),
               retire_stores=("memory",),
               rotation_prev_keypair=operator)
    assert CadenceRunner(tmp_path, policy, **cfg) \
        .tick(at(10)).checkpoint_seq == 2
    write_receipts(tmp_path, 9)
    result = CadenceRunner(tmp_path, policy, **cfg).tick(at(20))
    assert result.checkpoint_seq == 3
    assert "already" in result.detail


def test_a7_byte_cap_reservation_covers_tick(tmp_path, monkeypatch):
    write_receipts(tmp_path, 1)
    provider = MockAnchor()
    policy = CadencePolicy(every_n_records=100, anchor=True,
                           max_publishes_per_tick=5)
    # Five unanchored checkpoints queued.
    r = CadenceRunner(tmp_path, CadencePolicy(every_n_records=1))
    for i in range(5):
        write_receipts(tmp_path, i + 1)
        r.tick(at(i * 10))
    import evidence_runtime.cadence as cadence_mod
    real_log = cadence_mod.EventLog
    size = (tmp_path / "cadence-state.jsonl").stat().st_size

    def capped_log(path, **kwargs):
        return real_log(path, max_store_bytes=size + 6000, **kwargs)

    monkeypatch.setattr(cadence_mod, "EventLog", capped_log)
    anchored = CadenceRunner(tmp_path, policy,
                             anchor_provider=provider)
    with pytest.raises(ValueError, match="state cap"):
        anchored.tick(at(100))
    assert provider.calls == []  # refused before any spend


def test_a8_fetch_failed_status_does_not_confirm(tmp_path):
    write_receipts(tmp_path, 1)
    provider = MockAnchor()
    r = CadenceRunner(
        tmp_path, CadencePolicy(every_n_records=1, anchor=True),
        anchor_provider=provider)
    assert r.tick(at(0)).anchor_status == "published"
    assert provider.calls == [1]
    cp = load_checkpoint(
        tmp_path / "checkpoints" / "checkpoint-000001.json")
    provider.fetch_record = lambda seq: {
        "seq": seq, "checkpoint_hash": cp["hash"],
        "status": "failed"}
    result = CadenceRunner(
        tmp_path, CadencePolicy(every_n_records=1, anchor=True),
        anchor_provider=provider).tick(at(10))
    # Failed fetch re-queues instead of confirming the claim.
    assert provider.calls == [1, 1]
    assert "re-queued" in result.detail


def test_a9_predecessor_orphan_identity_bound(tmp_path):
    write_receipts(tmp_path, 3)
    operator = KeyPair.generate()
    new_signer = KeyPair.generate()
    prev, _ = checkpoint_workspace(
        tmp_path, seq=1, expected_stores=("receipts",),
        signer_keypair=operator, signer_id="operator",
        created_at=at(0).isoformat())
    orphan, _ = checkpoint_workspace(
        tmp_path, seq=2, prev_checkpoint=prev,
        expected_stores=("receipts",),
        signer_keypair=operator, signer_id="mallory",
        created_at=at(10).isoformat())

    class Registry:
        def get(self, identity_id):
            return None

        def check_expected(self, **kwargs):
            return None

    r = CadenceRunner(
        tmp_path, CadencePolicy(every_n_records=1),
        signer_keypair=new_signer, signer_id="operator",
        identity_registry=Registry(),
        rotation_prev_keypair=operator,
        expected_stores=("receipts",))
    stores = collect_workspace_stores(
        tmp_path, expected_stores=("receipts",))
    with pytest.raises(ValueError, match="identity_id is not bound"):
        r._validate_orphan(orphan, prev, stores, at(20))


def test_a10_config_contract(tmp_path):
    write_receipts(tmp_path, 1)
    with pytest.raises(ValueError):
        CadencePolicy(every_seconds=10 ** 400)
    with pytest.raises(ValueError):
        CadencePolicy(every_n_records=10 ** 400)
    with pytest.raises(ValueError):
        CadenceRunner(tmp_path, CadencePolicy(every_n_records=1),
                      retire_stores="xyz")
    with pytest.raises(ValueError):
        CadenceRunner(tmp_path, CadencePolicy(every_n_records=1),
                      retire_stores=123)
    with pytest.raises(ValueError):
        CadenceRunner(tmp_path, CadencePolicy(every_n_records=1),
                      expected_stores=[])
    with pytest.raises(ValueError):
        CadenceRunner(tmp_path, CadencePolicy(every_n_records=1),
                      expected_stores="receipts")
    with pytest.raises(ValueError):
        CadenceRunner(tmp_path, CadencePolicy(every_n_records=1),
                      lock_stale_seconds=10 ** 400)
