"""Audit ff5dd38 slice A regressions (N1-N9, cadence):
lockfile-unlink fencing via durable publish intent, fork-safe
lock fd, forged state timing, generic-provider unknown outcome,
retire/rotation passthrough idempotence, provider-string caps,
predecessor identity binding without registry, config/replay
type contract. Mocked providers only; no live tx."""
import json
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from evidence_runtime._eventlog import EventLog
from evidence_runtime.cadence import (CadencePolicy, CadenceRunner,
                                      _TickLock, _replay)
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


def forge_state(root, mutate):
    records = [json.loads(line) for line in
               (root / "cadence-state.jsonl").read_text().splitlines()
               if line.strip()]
    mutate(records)
    (root / "cadence-state.jsonl").write_text(
        "".join(json.dumps(r, sort_keys=True) + "\n"
                for r in rehash(records)))


# -- N1: lockfile unlink during publish cannot double-publish ----

def test_n1_unlink_during_publish_successor_refuses_same_seq(
        tmp_path):
    write_receipts(tmp_path, 1)
    calls = []
    successor_results = []
    tick_lock = tmp_path / "cadence-state.jsonl.tick.lock"

    class UnlinkingAnchor:
        def publish(self, checkpoint):
            calls.append(checkpoint["seq"])
            # Holder is inside the provider call; a third party
            # unlinks the tick lockfile and a successor tick
            # acquires a fresh inode and runs to completion.
            tick_lock.unlink()
            successor = CadenceRunner(
                tmp_path,
                CadencePolicy(every_n_records=1, anchor=True),
                anchor_provider=MockAnchor())
            successor_results.append(successor.tick(at(0)))
            return checkpoint["hash"]

    holder = CadenceRunner(
        tmp_path, CadencePolicy(every_n_records=1, anchor=True),
        anchor_provider=UnlinkingAnchor())
    # Resumed holder cannot record over the successor; the
    # publish happened exactly once and the intent remains
    # submitted-unknown instead of a second publish.
    with pytest.raises(ValueError, match="lock lost"):
        holder.tick(at(0))
    assert calls == [1]
    assert successor_results[0].submitted_unknown_seqs == (1,)
    assert "submitted-unknown" in successor_results[0].detail
    # Later generic-provider ticks still refuse to republish.
    provider = MockAnchor()
    result = CadenceRunner(
        tmp_path, CadencePolicy(every_n_records=1, anchor=True),
        anchor_provider=provider).tick(at(10))
    assert provider.calls == []
    assert result.submitted_unknown_seqs == (1,)
    assert result.anchor_status == "submitted-unknown"


def test_n1_unlink_before_provider_call_aborts_holder(
        tmp_path, monkeypatch):
    # Pause seam between the fencing check and the provider
    # call: intent is durable, successor refuses, holder's
    # final inode check refuses, successor later publishes once.
    write_receipts(tmp_path, 1)
    provider = MockAnchor()
    holder = CadenceRunner(
        tmp_path, CadencePolicy(every_n_records=1, anchor=True),
        anchor_provider=provider)
    real_publish = CadenceRunner._publish
    successor_results = []

    def paused_publish(self, checkpoint, attempt):
        (tmp_path / "cadence-state.jsonl.tick.lock").unlink()
        successor = CadenceRunner(
            tmp_path, CadencePolicy(every_n_records=1, anchor=True),
            anchor_provider=provider)
        successor_results.append(successor.tick(at(0)))
        return real_publish(self, checkpoint, attempt)

    monkeypatch.setattr(CadenceRunner, "_publish", paused_publish)
    with pytest.raises(ValueError, match="lock lost"):
        holder.tick(at(0))
    monkeypatch.undo()
    assert provider.calls == []  # neither holder nor successor
    assert successor_results[0].submitted_unknown_seqs == (1,)
    # Holder provably never published, so its intent was
    # cleared and the next tick publishes exactly once.
    result = CadenceRunner(
        tmp_path, CadencePolicy(every_n_records=1, anchor=True),
        anchor_provider=provider).tick(at(10))
    assert provider.calls == [1]
    assert result.anchor_status == "published"


# -- N2: forked child does not inherit/wedge the flock -----------

def test_n2_forked_child_closes_lock_fd(tmp_path):
    lock_path = tmp_path / "state.jsonl.tick.lock"
    first = _TickLock(lock_path, stale_seconds=600)
    assert first.acquire()
    assert os.get_inheritable(first._fd) is False
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:  # child: daemon-like, outlives parent release
        try:
            os.close(read_fd)
            os.write(write_fd, b"ready")
            time.sleep(30)
        finally:
            os._exit(0)
    try:
        os.close(write_fd)
        assert os.read(read_fd, 5) == b"ready"
        os.close(read_fd)
        first.release()
        # Child still lives but must not hold the flock hostage.
        second = _TickLock(lock_path, stale_seconds=600)
        assert second.acquire()
        assert second.still_owned()
        second.release()
    finally:
        os.kill(pid, 9)
        os.waitpid(pid, 0)


# -- N4: forged unsigned state timing ------------------------------

def test_n4_forged_future_at_does_not_wedge(tmp_path):
    write_receipts(tmp_path, 1)
    r = CadenceRunner(tmp_path, CadencePolicy(every_n_records=1))
    assert r.tick(at(0)).checkpoint_seq == 1

    def forge(records):
        for record in records:
            record["at"] = at(3650 * 86400).isoformat()

    forge_state(tmp_path, forge)
    write_receipts(tmp_path, 2)
    result = CadenceRunner(
        tmp_path, CadencePolicy(every_n_records=1)).tick(at(10))
    assert result.checkpoint_seq == 2
    assert "state-claimed" in result.detail
    assert "wall-clock bound" in result.detail


def test_n4_forged_first_seen_cannot_force_mint(tmp_path):
    write_receipts(tmp_path, 1)
    policy = CadencePolicy(every_seconds=60)
    r = CadenceRunner(tmp_path, policy)
    assert r.tick(at(0)).outcome == "skipped"

    def forge(records):
        for record in records:
            record["at"] = at(-3650 * 86400).isoformat()

    forge_state(tmp_path, forge)
    result = CadenceRunner(tmp_path, policy).tick(at(10))
    assert result.outcome == "skipped"  # no mint on forged elapsed
    assert result.checkpoint_seq is None
    assert "state-claimed first_seen" in result.detail
    assert "re-observing" in result.detail
    # After a genuine re-observation interval, time mint works
    # and is labelled state-claimed.
    result = CadenceRunner(tmp_path, policy).tick(at(100))
    assert (result.outcome, result.checkpoint_seq) == \
        ("checkpointed", 1)
    assert "state-claimed" in result.detail


def test_n4_forged_future_first_seen_does_not_wedge(tmp_path):
    write_receipts(tmp_path, 1)
    policy = CadencePolicy(every_n_records=1, every_seconds=60)
    r = CadenceRunner(tmp_path, policy)
    assert r.tick(at(0)).checkpoint_seq == 1

    def forge(records):
        records[0]["at"] = at(3650 * 86400).isoformat()

    forge_state(tmp_path, forge)
    result = CadenceRunner(tmp_path, policy).tick(at(10))
    assert result.outcome == "skipped"
    assert "state-claimed" in result.detail


# -- N5: generic publish-only provider, result-append failure ----

def test_n5_generic_provider_result_append_failure_no_republish(
        tmp_path, monkeypatch):
    write_receipts(tmp_path, 1)
    provider = MockAnchor()  # publish-only, no fetch surface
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
    # Intent durable before publish: outcome is submitted-
    # unknown, never blindly republished for a generic provider.
    result = CadenceRunner(
        tmp_path, CadencePolicy(every_n_records=1, anchor=True),
        anchor_provider=provider).tick(at(10))
    assert provider.calls == [1]
    assert result.submitted_unknown_seqs == (1,)
    assert "submitted-unknown" in result.detail
    assert "operator resolution" in result.detail
    intent = tmp_path / \
        "cadence-state.jsonl.publish-intent-1.json"
    assert intent.exists()


def test_n5_crash_before_publish_generic_stays_unknown(tmp_path):
    write_receipts(tmp_path, 1)

    class Crash:
        def __init__(self):
            self.calls = []

        def publish(self, checkpoint):
            self.calls.append(checkpoint["seq"])
            raise KeyboardInterrupt

    provider = Crash()
    r = CadenceRunner(
        tmp_path, CadencePolicy(every_n_records=1, anchor=True),
        anchor_provider=provider)
    with pytest.raises(KeyboardInterrupt):
        r.tick(at(0))
    # Even though the provider may not have published, cadence
    # cannot prove it for a generic provider: no republish.
    result = CadenceRunner(
        tmp_path, CadencePolicy(every_n_records=1, anchor=True),
        anchor_provider=provider).tick(at(10))
    assert provider.calls == [1]
    assert result.submitted_unknown_seqs == (1,)


def test_n5_fetch_provider_reconciles_unknown(tmp_path, monkeypatch):
    write_receipts(tmp_path, 1)

    class FetchAnchor:
        def __init__(self):
            self.calls = []
            self.anchored = {}

        def publish(self, checkpoint):
            self.calls.append(checkpoint["seq"])
            self.anchored[checkpoint["seq"]] = checkpoint["hash"]
            return checkpoint["hash"]

        def fetch(self, seq):
            return self.anchored.get(seq)

    provider = FetchAnchor()
    r = CadenceRunner(
        tmp_path, CadencePolicy(every_n_records=1, anchor=True),
        anchor_provider=provider)
    real_append = EventLog.append
    failed = []

    def flaky_append(self, body):
        if body.get("outcome") == "anchor_retry" and not failed:
            failed.append(True)
            raise OSError("disk seam")
        return real_append(self, body)

    monkeypatch.setattr(EventLog, "append", flaky_append)
    with pytest.raises(OSError):
        r.tick(at(0))
    monkeypatch.undo()
    result = CadenceRunner(
        tmp_path, CadencePolicy(every_n_records=1, anchor=True),
        anchor_provider=provider).tick(at(10))
    assert provider.calls == [1]  # fetch-confirmed, no republish
    assert result.submitted_unknown_seqs == ()
    assert not (tmp_path /
                "cadence-state.jsonl.publish-intent-1.json").exists()


def test_n5_fetch_proves_absence_allows_one_republish(tmp_path):
    write_receipts(tmp_path, 1)
    provider = MockAnchor()
    r = CadenceRunner(
        tmp_path, CadencePolicy(every_n_records=1, anchor=True),
        anchor_provider=provider)
    assert r.tick(at(0)).anchor_status == "published"
    # Plant a well-formed unresolved intent for a new pending
    # seq whose fetch proves absence: republish is allowed once.
    write_receipts(tmp_path, 2)
    provider2 = MockAnchor()
    provider2.fetch = lambda seq: None
    # Mint seq2 without anchoring, then plant intent.
    CadenceRunner(tmp_path, CadencePolicy(every_n_records=1)) \
        .tick(at(10))
    cp2 = load_checkpoint(
        tmp_path / "checkpoints" / "checkpoint-000002.json")
    intent = {"seq": 2, "checkpoint_hash": cp2["hash"],
              "attempt": 1, "fencing_token": "prior-holder",
              "pid": 1, "created_at": at(10).isoformat(),
              "provider_shape": "publish"}
    (tmp_path / "cadence-state.jsonl.publish-intent-2.json") \
        .write_text(canonical(intent))
    result = CadenceRunner(
        tmp_path, CadencePolicy(every_n_records=1, anchor=True),
        anchor_provider=provider2).tick(at(20))
    # Seq1 state-claimed published but fetch proves absence
    # (F4 re-queue); seq2 intent cleared by fetch absence.
    assert provider2.calls == [1, 2]
    assert "fetch proves no anchor" in result.detail


# -- N6: retire typo + passthrough idempotence ---------------------

def test_n6_retire_typo_refused(tmp_path):
    write_receipts(tmp_path, 1)
    with pytest.raises(ValueError, match="unknown retire_stores"):
        CadenceRunner(tmp_path, CadencePolicy(every_n_records=1),
                      retire_stores=("memori",))
    with pytest.raises(ValueError, match="unknown expected_stores"):
        CadenceRunner(tmp_path, CadencePolicy(every_n_records=1),
                      expected_stores=("receipts", "memori"))


def test_n6_repeated_retire_passthrough_mints_once(tmp_path):
    write_receipts(tmp_path, 3)
    operator = KeyPair.generate()
    policy = CadencePolicy(every_n_records=100)
    r = CadenceRunner(
        tmp_path, policy, signer_keypair=operator,
        signer_id="operator",
        expected_stores=("receipts", "memory"))
    # Growth 3 < 100 and no passthrough pending yet: mint seq1
    # via a growth policy first.
    r1 = CadenceRunner(
        tmp_path, CadencePolicy(every_n_records=3),
        signer_keypair=operator, signer_id="operator",
        expected_stores=("receipts", "memory"))
    assert r1.tick(at(0)).checkpoint_seq == 1
    # Same retire config repeated (expected_stores still lists
    # memory): exactly one retirement mint, then skipped.
    cfg = dict(signer_keypair=operator, signer_id="operator",
               expected_stores=("receipts", "memory"),
               retire_stores=("memory",))
    result = CadenceRunner(tmp_path, policy, **cfg).tick(at(10))
    assert (result.checkpoint_seq, result.reason) == \
        (2, "passthrough")
    cp2 = load_checkpoint(
        tmp_path / "checkpoints" / "checkpoint-000002.json")
    assert cp2["coverage"] == ["receipts"]
    for tick_at in (20, 30, 40):
        result = CadenceRunner(tmp_path, policy, **cfg) \
            .tick(at(tick_at))
        assert result.outcome == "skipped"
        assert result.checkpoint_seq == 2
    assert not (tmp_path / "checkpoints" /
                "checkpoint-000003.json").exists()


def test_n6_repeated_rotation_passthrough_mints_once(tmp_path):
    write_receipts(tmp_path, 1)
    operator = KeyPair.generate()
    r = CadenceRunner(
        tmp_path, CadencePolicy(every_n_records=1),
        signer_keypair=operator, signer_id="operator",
        expected_stores=("receipts",))
    assert r.tick(at(0)).checkpoint_seq == 1
    new_signer = KeyPair.generate()
    cfg = dict(signer_keypair=new_signer, signer_id="operator",
               expected_stores=("receipts",),
               rotation_prev_keypair=operator)
    policy = CadencePolicy(every_n_records=100)
    result = CadenceRunner(tmp_path, policy, **cfg).tick(at(10))
    assert (result.checkpoint_seq, result.reason) == \
        (2, "passthrough")
    for tick_at in (20, 30):
        result = CadenceRunner(tmp_path, policy, **cfg) \
            .tick(at(tick_at))
        assert result.outcome == "skipped"
        assert result.checkpoint_seq == 2


def test_n6_never_covered_retire_refused(tmp_path):
    write_receipts(tmp_path, 1)
    r = CadenceRunner(
        tmp_path, CadencePolicy(every_n_records=1),
        expected_stores=("receipts",))
    assert r.tick(at(0)).checkpoint_seq == 1
    with pytest.raises(ValueError, match="never covered"):
        CadenceRunner(
            tmp_path, CadencePolicy(every_n_records=1),
            expected_stores=("receipts",),
            retire_stores=("memory",)).tick(at(10))


# -- N7: provider cluster capped, reservation worst-case -----------

def test_n7_uncapped_provider_cluster_capped_and_recorded(
        tmp_path, monkeypatch):
    write_receipts(tmp_path, 1)
    CadenceRunner(tmp_path, CadencePolicy(every_n_records=1),
                  expected_stores=("receipts",)) \
        .tick(at(0))  # seq1 unanchored

    class HugeCluster:
        def publish_record(self, checkpoint):
            return {"seq": checkpoint["seq"],
                    "checkpoint_hash": checkpoint["hash"],
                    "status": "anchored",
                    "tx_signature": "t" * 60_000,
                    "cluster": "c" * 60_000}

    provider = HugeCluster()
    policy = CadencePolicy(every_n_records=100, anchor=True,
                           max_publishes_per_tick=1)
    r = CadenceRunner(tmp_path, policy, anchor_provider=provider,
                      expected_stores=("receipts",))
    monkeypatch.setattr(r, "_recognised_provider", lambda: True)
    monkeypatch.setattr(r, "_evidence_verified",
                        lambda record, cp: True)
    # Exact-fit byte cap: reservation for worst_events events.
    import evidence_runtime.cadence as cadence_mod
    real_log = cadence_mod.EventLog
    size = (tmp_path / "cadence-state.jsonl").stat().st_size
    commits = {"receipts": {"length": 1, "head_hash": "0" * 64,
                            "absent": False}}
    per_event = r._event_bytes_estimate(commits)
    worst_events = 1 + 2  # max_publishes + creation/skipped

    def capped_log(path, **kwargs):
        return real_log(
            path, max_store_bytes=size + per_event * worst_events,
            **kwargs)

    monkeypatch.setattr(cadence_mod, "EventLog", capped_log)
    result = r.tick(at(10))
    assert result.anchor_status == "anchored"
    history = r.run_history()
    detail = history[-1]["anchor_results"][0]["detail"]
    assert len(detail) <= 512
    assert "c" * 200 not in detail
    assert "t" * 200 not in detail


def test_n7_provider_exception_string_capped(tmp_path):
    write_receipts(tmp_path, 1)

    class Boom:
        def publish(self, checkpoint):
            raise RuntimeError("x" * 60_000)

    r = CadenceRunner(
        tmp_path, CadencePolicy(every_n_records=1, anchor=True),
        anchor_provider=Boom())
    result = r.tick(at(0))
    assert result.anchor_status == "failed"
    detail = r.run_history()[-1]["anchor_results"][0]["detail"]
    assert len(detail) <= 512


# -- N8: predecessor orphan identity without registry --------------

def test_n8_predecessor_identity_unbound_without_registry(tmp_path):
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
    r = CadenceRunner(
        tmp_path, CadencePolicy(every_n_records=1),
        signer_keypair=new_signer, signer_id="operator",
        rotation_prev_keypair=operator,
        expected_stores=("receipts",))
    stores = collect_workspace_stores(
        tmp_path, expected_stores=("receipts",))
    with pytest.raises(ValueError, match="not bound"):
        r._validate_orphan(orphan, prev, stores, at(20))
    # Control: same identity, rotated key binds without registry.
    legit, _ = checkpoint_workspace(
        tmp_path, seq=2, prev_checkpoint=prev,
        expected_stores=("receipts",),
        signer_keypair=operator, signer_id="operator",
        created_at=at(10).isoformat())
    label = r._validate_orphan(legit, prev, stores, at(20))
    assert "rotation predecessor" in label


# -- N9: config/replay type contract --------------------------------

def test_n9_config_path_types_value_error(tmp_path):
    write_receipts(tmp_path, 1)
    policy = CadencePolicy(every_n_records=1)
    for bad in (123, 1.5, [], {}, object(), b"/tmp", ""):
        with pytest.raises(ValueError):
            CadenceRunner(bad, policy)
        with pytest.raises(ValueError):
            CadenceRunner(tmp_path, policy, state_path=bad)
        with pytest.raises(ValueError):
            CadenceRunner(tmp_path, policy, checkpoint_dir=bad)


def test_n9_replay_huge_numbers_value_error(tmp_path):
    write_receipts(tmp_path, 1)
    r = CadenceRunner(tmp_path, CadencePolicy(every_n_records=1))
    r.tick(at(0))
    template = r.run_history()[0]
    for mutation in ({"elapsed_seconds": 10**400},
                     {"growth": 10**400},
                     {"growth": 10**13},
                     {"elapsed_seconds": 10**13},
                     {"checkpoint_seq": 10**400}):
        record = dict(template, **mutation)
        body = {k: v for k, v in record.items() if k != "hash"}
        record["hash"] = sha256_hex(canonical(body))
        with pytest.raises(ValueError):
            _replay([record])
