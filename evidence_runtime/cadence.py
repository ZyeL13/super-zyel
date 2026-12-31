"""Automatic checkpoint + anchor cadence (audit residual M8).

Checkpointing used to be a manual API/CLI act: the verifiable
ledger only lived if the operator remembered to checkpoint and
anchor. ``CadenceRunner`` closes that gap with a policy --
checkpoint every N new records and/or every T seconds, optionally
anchor each checkpoint -- that an external scheduler invokes:

    # crontab: tick every 10 minutes; the runner decides if a
    # checkpoint is due, so over-ticking is harmless.
    */10 * * * * cd /path/to/workspace && python3 -c \
      "from evidence_runtime.cadence import CadencePolicy, CadenceRunner; \
       CadenceRunner('.', CadencePolicy(every_n_records=50, \
       every_seconds=3600, anchor=False)).tick()"

This is a runner, not a daemon: nothing here schedules itself,
and a workspace nobody ticks does not checkpoint. That is the
honest shape for a stdlib-only runtime -- cron/systemd own the
clock, this module owns the decision and the bookkeeping.

Semantics, fail-closed throughout:

- Due by growth: total record growth across covered stores since
  the last checkpoint reaches ``every_n_records``. Due by time:
  ``every_seconds`` elapsed since the last checkpoint (or since
  the first observed tick, before any checkpoint exists). A
  time-due tick with no store change mints a heartbeat checkpoint,
  labelled ``heartbeat`` in the run history, never disguised as
  growth. A tick that is not due records ``skipped`` and mints
  nothing. Frequent ticks cannot postpone the time trigger:
  elapsed is measured from the last checkpoint, not the last tick.
- State is a hash-chained append-only JSONL run history
  (``cadence-state.jsonl`` by default): every tick's outcome,
  reason, checkpoint seq/hash, store lengths/heads at the
  checkpoint, growth, elapsed, and anchor results. Replay
  re-derives last checkpoint, anchored seqs, and the pending
  anchor queue; a tampered or semantically impossible history
  fails load, it is never silently reset.
- Checkpoint files (``checkpoints/checkpoint-NNNNNN.json``) are
  written before the state event that records them, with an
  atomic no-clobber link. Crash safety is reconciliation, not
  hope: every tick scans the checkpoint directory, validates
  shape/hash/signature/chain linkage, and adopts any checkpoint
  the state does not know yet (crash between checkpoint write
  and state save) instead of minting a duplicate seq. State
  claiming a checkpoint whose file is gone, a gap in the file
  sequence, or a hash conflict between state and file all fail
  closed.
- Anchoring is optional and provider-injected. With
  ``anchor=True`` and an ``anchor_keypair`` (and no injected
  provider) the provider is ``SolanaAnchorProvider`` on its
  devnet default; mainnet stays behind that provider's existing
  double acknowledgement and no cadence path enables it. An
  anchor failure never loses the checkpoint: the failure is
  recorded, the checkpoint joins the pending queue, and the
  next tick retries it before deciding anything else. A
  checkpoint already recorded anchored/published is never
  published again; a crash between publish and state save can
  re-call publish, which the Solana/local providers make
  idempotent for the identical checkpoint (no second fee, no
  conflicting anchor). Devnet anchoring costs zero-value SOL;
  if mainnet is ever enabled by the operator, each anchored
  checkpoint costs one memo transaction fee, so anchor cadence
  is a real (if small) recurring cost there.
- Ticks are serialised by an ownership-token lockfile beside
  the state (heartbeat-refreshed while held, rename-and-check
  steal of a stale lock, release removes only a lock still
  owned). A concurrent tick returns outcome ``locked`` and
  records nothing; exactly one tick wins.
- The clock is injectable for tests. A tick timestamp earlier
  than the last recorded run or the previous checkpoint is
  refused (monotonic guard): backdated history is not written.

Honest limits: cadence state itself is not one of the
checkpointed stores (it records checkpoints, so committing to
it from inside a checkpoint would be circular); its hash chain
is tamper-evident against an externally stored anchor, like
every store here, and the anchored checkpoint hashes are the
external commitment. A generic injected provider's ``publish``
returning the checkpoint hash is recorded as ``published``, not
``anchored`` -- on-chain credit remains verify_bundle's call,
with its recognised-provider and pinning rules. Growth counts
records, not importance: a same-length rewrite with no growth
waits for the time trigger (and then checkpoint creation
refuses it against the previous checkpoint, as it should).
"""
from __future__ import annotations

import math
import os
import re
import secrets
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from ._eventlog import EventLog, check_chain_record
from .checkpoint import (checkpoint_hash, checkpoint_workspace,
                         collect_workspace_stores, load_checkpoint,
                         store_commit, validate_checkpoint_shape,
                         verify_checkpoint_signature)
from .gate import strict_json
from .schema import GENESIS, canonical

_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_CHECKPOINT_FILE_RE = re.compile(r"^checkpoint-(\d{6})\.json$")

_OUTCOMES = frozenset({
    "checkpointed", "checkpointed_anchor_failed",
    "heartbeat", "heartbeat_anchor_failed",
    "skipped", "anchor_retry", "anchor_retry_failed",
    "reconciled", "reconciled_anchor_failed",
})
_CREATION_OUTCOMES = frozenset({
    "checkpointed", "checkpointed_anchor_failed",
    "heartbeat", "heartbeat_anchor_failed",
    "reconciled", "reconciled_anchor_failed",
})
_REASONS = frozenset({
    "growth", "time", "growth+time", "none",
    "anchor_retry", "reconciled",
})
_ANCHOR_STATUSES = frozenset({
    "disabled", "not_applicable", "anchored", "published",
    "failed", "submitted-unconfirmed",
})
_ANCHOR_RESULT_STATUSES = frozenset({
    "anchored", "published", "failed", "submitted-unconfirmed",
})
_EVENT_KEYS = {
    "type", "at", "outcome", "reason", "checkpoint_seq",
    "checkpoint_hash", "stores", "growth", "elapsed_seconds",
    "anchor_status", "anchor_results", "reconciled_seq",
    "seq", "prev_hash", "hash",
}


def _parse_iso(value) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(
            value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat()


@dataclass(frozen=True)
class CadencePolicy:
    """When to checkpoint. At least one trigger is required.

    ``every_n_records``: checkpoint once covered stores have
    grown by this many records since the last checkpoint.
    ``every_seconds``: checkpoint once this long has passed
    since the last checkpoint (heartbeat if nothing changed).
    ``anchor``: publish each new checkpoint via the runner's
    anchor provider, retrying failures on later ticks."""

    every_n_records: int | None = None
    every_seconds: float | None = None
    anchor: bool = False

    def __post_init__(self):
        if self.every_n_records is not None and (
                type(self.every_n_records) is not int
                or self.every_n_records < 1):
            raise ValueError(
                "every_n_records must be a positive int or None")
        if self.every_seconds is not None and (
                type(self.every_seconds) not in (int, float)
                or isinstance(self.every_seconds, bool)
                or not math.isfinite(self.every_seconds)
                or self.every_seconds <= 0):
            raise ValueError(
                "every_seconds must be a positive number or None")
        if type(self.anchor) is not bool:
            raise ValueError("anchor must be a bool")
        if self.every_n_records is None \
                and self.every_seconds is None:
            raise ValueError(
                "cadence policy needs at least one trigger: "
                "every_n_records and/or every_seconds")


@dataclass(frozen=True)
class TickResult:
    outcome: str
    reason: str
    checkpoint_seq: int | None = None
    checkpoint_hash: str | None = None
    growth: int = 0
    elapsed_seconds: float | None = None
    anchor_status: str = "not_applicable"
    reconciled_seq: int | None = None
    detail: str = ""


@dataclass
class _Derived:
    first_seen_at: datetime | None = None
    last_run_at: datetime | None = None
    last_checkpoint_seq: int | None = None
    last_checkpoint_hash: str | None = None
    last_checkpoint_at: datetime | None = None
    baseline_stores: dict = field(default_factory=dict)
    checkpoint_hashes: dict = field(default_factory=dict)
    anchored_seqs: set = field(default_factory=set)
    pending_anchors: list = field(default_factory=list)


def _validate_stores_snapshot(stores) -> None:
    if not isinstance(stores, dict):
        raise ValueError("cadence stores snapshot must be an object")
    for name, commit in stores.items():
        if not isinstance(name, str) or not name \
                or not isinstance(commit, dict) \
                or set(commit) != {"length", "head_hash", "absent"}:
            raise ValueError(
                f"cadence store snapshot malformed: {name!r}")
        if type(commit["length"]) is not int \
                or commit["length"] < 0 \
                or not isinstance(commit["head_hash"], str) \
                or not _HASH_RE.match(commit["head_hash"]) \
                or type(commit["absent"]) is not bool:
            raise ValueError(
                f"cadence store snapshot malformed: {name!r}")
        if commit["length"] == 0 \
                and commit["head_hash"] != GENESIS:
            raise ValueError(
                f"cadence store {name!r}: empty head must be genesis")
        if commit["absent"] and commit["length"] != 0:
            raise ValueError(
                f"cadence store {name!r}: absent with records")


def _replay(records: list[dict]) -> _Derived:
    """Re-derive cadence state from the run history, refusing
    anything semantically impossible (tamper fails closed)."""
    derived = _Derived()
    prev_hash = GENESIS
    pending: dict[int, str] = {}
    for index, record in enumerate(records, start=1):
        check_chain_record(record, index, prev_hash,
                           _EVENT_KEYS, "cadence")
        prev_hash = record["hash"]
        if record["type"] != "run":
            raise ValueError("cadence record type must be 'run'")
        at = _parse_iso(record["at"])
        if at is None:
            raise ValueError("cadence run timestamp malformed")
        if derived.last_run_at is not None and at < derived.last_run_at:
            raise ValueError("cadence run timestamps go backwards")
        if derived.first_seen_at is None:
            derived.first_seen_at = at
        derived.last_run_at = at
        outcome, reason = record["outcome"], record["reason"]
        if outcome not in _OUTCOMES or reason not in _REASONS:
            raise ValueError("cadence outcome/reason unrecognised")
        if record["anchor_status"] not in _ANCHOR_STATUSES:
            raise ValueError("cadence anchor_status unrecognised")
        if type(record["growth"]) is not int or record["growth"] < 0:
            raise ValueError("cadence growth malformed")
        elapsed = record["elapsed_seconds"]
        if elapsed is not None and (
                type(elapsed) not in (int, float)
                or isinstance(elapsed, bool)
                or not math.isfinite(elapsed) or elapsed < 0):
            raise ValueError("cadence elapsed_seconds malformed")
        _validate_stores_snapshot(record["stores"])
        seq, cp_hash = record["checkpoint_seq"], \
            record["checkpoint_hash"]
        if (seq is None) != (cp_hash is None):
            raise ValueError(
                "cadence checkpoint seq/hash must pair")
        if seq is not None and (type(seq) is not int or seq < 1
                                or not _HASH_RE.match(cp_hash)):
            raise ValueError("cadence checkpoint seq/hash malformed")
        reconciled = record["reconciled_seq"]
        if reconciled is not None and reconciled != seq:
            raise ValueError(
                "cadence reconciled_seq must name the checkpoint")
        if outcome in _CREATION_OUTCOMES:
            expected = (derived.last_checkpoint_seq or 0) + 1
            if seq != expected:
                raise ValueError(
                    "cadence checkpoint seq is not contiguous")
            if not record["stores"]:
                raise ValueError(
                    "cadence checkpoint run has no store snapshot")
            derived.last_checkpoint_seq = seq
            derived.last_checkpoint_hash = cp_hash
            derived.last_checkpoint_at = at
            derived.baseline_stores = record["stores"]
            derived.checkpoint_hashes[seq] = cp_hash
            if record["anchor_status"] in (
                    "failed", "submitted-unconfirmed"):
                pending[seq] = cp_hash
        else:
            if seq != derived.last_checkpoint_seq \
                    or cp_hash != derived.last_checkpoint_hash:
                raise ValueError(
                    "cadence non-creation run names a checkpoint "
                    "the history never created")
        results = record["anchor_results"]
        if not isinstance(results, list):
            raise ValueError("cadence anchor_results malformed")
        for result in results:
            if not isinstance(result, dict) or set(result) != {
                    "seq", "checkpoint_hash", "status", "detail"}:
                raise ValueError("cadence anchor result malformed")
            rseq = result["seq"]
            if type(rseq) is not int \
                    or derived.checkpoint_hashes.get(rseq) \
                    != result["checkpoint_hash"] \
                    or result["status"] not in _ANCHOR_RESULT_STATUSES \
                    or not isinstance(result["detail"], str):
                raise ValueError(
                    "cadence anchor result names an unknown or "
                    "mismatched checkpoint")
            if result["status"] in ("anchored", "published"):
                if rseq in derived.anchored_seqs:
                    raise ValueError(
                        "cadence checkpoint anchored twice in history")
                derived.anchored_seqs.add(rseq)
                pending.pop(rseq, None)
            elif rseq in derived.anchored_seqs:
                raise ValueError(
                    "cadence anchor failure recorded after success")
            else:
                pending[rseq] = result["checkpoint_hash"]
    derived.pending_anchors = sorted(pending.items())
    return derived


class _TickLock:
    """Ownership-token lockfile: heartbeat while held,
    rename-and-check steal when stale, release removes only a
    lock still owned by this holder."""

    def __init__(self, path: Path, *, stale_seconds: float):
        self.path = path
        self.stale_seconds = stale_seconds
        self.token = secrets.token_hex(16)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def _content(self) -> bytes:
        return canonical({
            "token": self.token, "pid": os.getpid(),
            "acquired_at": _iso(datetime.now(timezone.utc)),
        }).encode("utf-8")

    def _try_create(self) -> bool:
        try:
            fd = os.open(self.path,
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | getattr(os, "O_NOFOLLOW", 0), 0o600)
        except FileExistsError:
            return False
        with os.fdopen(fd, "wb") as fh:
            fh.write(self._content())
            fh.flush()
            os.fsync(fh.fileno())
        return True

    def _read(self) -> tuple[str | None, float]:
        try:
            stat = self.path.stat()
            raw = self.path.read_bytes()
        except OSError:
            return None, 0.0
        try:
            token = strict_json(raw).get("token")
        except (ValueError, AttributeError):
            token = None
        return (token if isinstance(token, str) else None,
                stat.st_mtime)

    def acquire(self) -> bool:
        if self.path.is_symlink() or self.path.parent.is_symlink():
            raise ValueError("cadence lock path symlink refused")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self._try_create():
            self._start_heartbeat()
            return True
        token, mtime = self._read()
        if token is None or time.time() - mtime <= self.stale_seconds:
            return False
        # Stale: rename-and-check. If what we moved is not the
        # stale lock we read, put it back and lose.
        trash = self.path.with_name(
            f".{self.path.name}.stale-{secrets.token_hex(6)}")
        try:
            os.rename(self.path, trash)
        except OSError:
            return False
        try:
            moved = strict_json(trash.read_bytes()).get("token")
        except (ValueError, AttributeError, OSError):
            moved = None
        if moved != token:
            try:
                os.link(trash, self.path)
            except OSError:
                pass
            trash.unlink(missing_ok=True)
            return False
        trash.unlink(missing_ok=True)
        if self._try_create():
            self._start_heartbeat()
            return True
        return False

    def _start_heartbeat(self) -> None:
        interval = max(0.05, min(30.0, self.stale_seconds / 3))

        def beat():
            while not self._stop.wait(interval):
                token, _ = self._read()
                if token != self.token:
                    return
                try:
                    os.utime(self.path)
                except OSError:
                    return

        self._thread = threading.Thread(
            target=beat, daemon=True, name="cadence-lock-heartbeat")
        self._thread.start()

    def still_owned(self) -> bool:
        token, _ = self._read()
        return token == self.token

    def release(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
        token, _ = self._read()
        if token == self.token:
            self.path.unlink(missing_ok=True)


class CadenceRunner:
    """Policy-driven checkpoint/anchor runner over a workspace.

    ``root`` holds the known workspace stores (receipts.jsonl,
    memory.jsonl, ...; see checkpoint.collect_workspace_stores).
    State defaults to ``root/cadence-state.jsonl``, checkpoint
    files to ``root/checkpoints/``. Signing options pass through
    to checkpoint_workspace; unsigned checkpoints are minted
    only when no signer is supplied and are labelled unsigned
    in the tick detail, never upgraded silently."""

    def __init__(self, root, policy: CadencePolicy, *,
                 state_path=None, checkpoint_dir=None,
                 anchor_provider=None, anchor_keypair=None,
                 signer_keypair=None, signer_id=None,
                 identity_registry=None,
                 expected_registry_anchor=None,
                 expected_genesis_fingerprint=None,
                 accept_unanchored_identity: bool = False,
                 expected_stores=None, clock=None,
                 lock_stale_seconds: float = 600.0):
        if not isinstance(policy, CadencePolicy):
            raise ValueError("policy must be a CadencePolicy")
        self.root = Path(root)
        if self.root.is_symlink() or not self.root.is_dir():
            raise ValueError(
                "cadence workspace root must be a real directory")
        self.policy = policy
        self.state_path = Path(state_path) if state_path is not None \
            else self.root / "cadence-state.jsonl"
        self.checkpoint_dir = Path(checkpoint_dir) \
            if checkpoint_dir is not None \
            else self.root / "checkpoints"
        for path, what in ((self.state_path, "state"),
                           (self.checkpoint_dir, "checkpoint dir")):
            if path.is_symlink() or path.parent.is_symlink():
                raise ValueError(
                    f"cadence {what} path symlink refused")
        if type(lock_stale_seconds) not in (int, float) \
                or isinstance(lock_stale_seconds, bool) \
                or not math.isfinite(lock_stale_seconds) \
                or lock_stale_seconds <= 0:
            raise ValueError("lock_stale_seconds must be positive")
        self.lock_stale_seconds = float(lock_stale_seconds)
        self.expected_stores = expected_stores
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._signer = {
            "signer_keypair": signer_keypair,
            "signer_id": signer_id,
            "identity_registry": identity_registry,
            "expected_registry_anchor": expected_registry_anchor,
            "expected_genesis_fingerprint":
                expected_genesis_fingerprint,
            "accept_unanchored_identity": accept_unanchored_identity,
        }
        self.anchor_provider = anchor_provider
        if policy.anchor and anchor_provider is None:
            if anchor_keypair is None:
                raise ValueError(
                    "policy.anchor=True needs an anchor_provider "
                    "or an anchor_keypair (Solana devnet default); "
                    "refusing to pretend anchoring is configured")
            from .solana_anchor import SolanaAnchorProvider
            self.anchor_provider = SolanaAnchorProvider(
                keypair=anchor_keypair)
        elif not policy.anchor and anchor_provider is not None:
            raise ValueError(
                "anchor_provider supplied but policy.anchor is "
                "False; refusing to silently ignore it")
        self._log = EventLog(
            self.state_path, label="cadence", replay=_replay)

    # -- state / files ------------------------------------------------
    def _derived(self) -> _Derived:
        return _replay(self._log.records)

    def state_anchor(self) -> tuple[int, str]:
        return self._log.anchor()

    def run_history(self) -> list[dict]:
        return self._log.audit_trail()

    def _scan_checkpoint_files(self) -> dict[int, dict]:
        found: dict[int, dict] = {}
        if not self.checkpoint_dir.exists():
            return found
        if self.checkpoint_dir.is_symlink() \
                or not self.checkpoint_dir.is_dir():
            raise ValueError(
                "cadence checkpoint dir must be a real directory")
        for path in sorted(self.checkpoint_dir.iterdir()):
            match = _CHECKPOINT_FILE_RE.match(path.name)
            if match is None:
                continue
            seq = int(match.group(1))
            checkpoint = load_checkpoint(path)
            errors = validate_checkpoint_shape(checkpoint)
            if errors or checkpoint.get("seq") != seq \
                    or checkpoint_hash(checkpoint) \
                    != checkpoint.get("hash"):
                raise ValueError(
                    f"cadence checkpoint file {path.name} is "
                    f"malformed or its hash does not recompute")
            if checkpoint["signer"] is not None and not \
                    verify_checkpoint_signature(checkpoint):
                raise ValueError(
                    f"cadence checkpoint file {path.name} "
                    "signature does not verify")
            if seq in found:
                raise ValueError(
                    f"duplicate cadence checkpoint file seq {seq}")
            found[seq] = checkpoint
        if found and sorted(found) != list(range(1, max(found) + 1)):
            raise ValueError(
                "cadence checkpoint files have a sequence gap; "
                "refusing to guess the missing checkpoint")
        prev_hash = GENESIS
        for seq in sorted(found):
            if found[seq]["prev_checkpoint_hash"] != prev_hash:
                raise ValueError(
                    f"cadence checkpoint seq {seq} does not chain "
                    "onto its predecessor file")
            prev_hash = found[seq]["hash"]
        return found

    def _write_checkpoint_file(self, checkpoint: dict) -> Path:
        self.checkpoint_dir.mkdir(parents=True, exist_ok=True)
        if self.checkpoint_dir.is_symlink():
            raise ValueError("cadence checkpoint dir symlink refused")
        path = self.checkpoint_dir / \
            f"checkpoint-{checkpoint['seq']:06d}.json"
        if path.is_symlink():
            raise ValueError("cadence checkpoint path symlink refused")
        data = canonical(checkpoint).encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.checkpoint_dir),
            prefix=".checkpoint-", suffix=".tmp")
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            try:
                os.link(tmp, path)  # atomic, refuses to clobber
            except FileExistsError:
                existing = load_checkpoint(path)
                if existing.get("hash") != checkpoint["hash"]:
                    raise ValueError(
                        f"checkpoint file for seq "
                        f"{checkpoint['seq']} already exists with "
                        "a different hash; refusing to overwrite")
            dir_fd = os.open(self.checkpoint_dir, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        finally:
            tmp.unlink(missing_ok=True)
        return path

    # -- anchoring ------------------------------------------------------
    def _publish(self, checkpoint: dict) -> dict:
        """One anchor attempt; returns an anchor-result record.
        Provider failure is data, not an exception: the
        checkpoint survives and the queue retries next tick."""
        provider = self.anchor_provider
        try:
            publish_record = getattr(provider, "publish_record", None)
            if callable(publish_record):
                record = publish_record(checkpoint)
                if not isinstance(record, dict) \
                        or record.get("checkpoint_hash") \
                        != checkpoint["hash"] \
                        or record.get("seq") != checkpoint["seq"]:
                    raise ValueError(
                        "anchor provider returned a record for a "
                        "different checkpoint")
                status = record.get("status")
                if status == "anchored":
                    detail = "confirmed"
                    if record.get("tx_signature"):
                        detail += f" tx={record['tx_signature']}"
                    if record.get("cluster"):
                        detail += f" cluster={record['cluster']}"
                    return {"seq": checkpoint["seq"],
                            "checkpoint_hash": checkpoint["hash"],
                            "status": "anchored", "detail": detail}
                if status == "submitted-unconfirmed":
                    return {"seq": checkpoint["seq"],
                            "checkpoint_hash": checkpoint["hash"],
                            "status": "submitted-unconfirmed",
                            "detail": "submitted, not yet confirmed; "
                                      "will reconcile next tick"}
                raise ValueError(
                    f"anchor provider status {status!r} is not "
                    "anchored")
            published = provider.publish(checkpoint)
            if published != checkpoint["hash"]:
                raise ValueError(
                    "anchor provider published a different hash")
            return {"seq": checkpoint["seq"],
                    "checkpoint_hash": checkpoint["hash"],
                    "status": "published",
                    "detail": "provider publish returned the "
                              "checkpoint hash (generic provider; "
                              "on-chain credit is verify_bundle's "
                              "call)"}
        except Exception as exc:  # recorded, retried next tick
            return {"seq": checkpoint["seq"],
                    "checkpoint_hash": checkpoint["hash"],
                    "status": "failed",
                    "detail": f"{type(exc).__name__}: {exc}"[:500]}

    # -- the tick ---------------------------------------------------------
    def tick(self, now=None) -> TickResult:
        moment = self._resolve_now(now)
        lock = _TickLock(
            self.state_path.with_name(
                self.state_path.name + ".lock"),
            stale_seconds=self.lock_stale_seconds)
        if not lock.acquire():
            return TickResult(
                outcome="locked", reason="none",
                detail="another cadence tick holds the lock; "
                       "this tick recorded nothing")
        try:
            return self._tick_locked(moment, lock)
        finally:
            lock.release()

    def _resolve_now(self, now) -> datetime:
        value = self._clock() if now is None else now
        if isinstance(value, str):
            parsed = _parse_iso(value)
            if parsed is None:
                raise ValueError(
                    "tick timestamp must be ISO-8601 with timezone")
            return parsed
        if isinstance(value, datetime):
            if value.tzinfo is None:
                raise ValueError(
                    "tick timestamp must be timezone-aware")
            return value.astimezone(timezone.utc)
        raise ValueError(
            "tick timestamp must be a datetime or ISO string")

    def _tick_locked(self, moment: datetime,
                     lock: _TickLock) -> TickResult:
        # Re-read state under the lock: another process may have
        # ticked since this runner was constructed.
        self._log = EventLog(
            self.state_path, label="cadence", replay=_replay)
        derived = self._derived()
        if derived.last_run_at is not None \
                and moment < derived.last_run_at:
            raise ValueError(
                "cadence tick timestamp precedes the last "
                "recorded run; refusing backdated history "
                "(monotonic guard)")
        files = self._scan_checkpoint_files()
        state_seq = derived.last_checkpoint_seq or 0
        file_seq = max(files) if files else 0
        if state_seq > file_seq:
            raise ValueError(
                f"cadence state records checkpoint seq {state_seq} "
                f"but checkpoint files only reach seq {file_seq}; "
                "refusing to mint a duplicate seq over a missing "
                "checkpoint file")
        for seq, known_hash in derived.checkpoint_hashes.items():
            if files[seq]["hash"] != known_hash:
                raise ValueError(
                    f"cadence state and checkpoint file disagree "
                    f"on seq {seq} hash; failing closed")

        stores = collect_workspace_stores(
            self.root, expected_stores=self.expected_stores)
        commits = {}
        for name, records in stores.items():
            commit = store_commit(records, name)
            commits[name] = {
                "length": commit["length"],
                "head_hash": commit["head_hash"],
                "absent": commit["absent"]}

        anchor_results: list[dict] = []
        if file_seq > state_seq:
            # Crash (or manual checkpoint) between checkpoint
            # file write and state save: adopt every unknown
            # seq in order, never duplicate.
            status = "disabled" if not self.policy.anchor \
                else "not_applicable"
            outcome = "reconciled"
            for adopt_seq in range(state_seq + 1, file_seq + 1):
                adopted = files[adopt_seq]
                adopted_at = _parse_iso(adopted["created_at"])
                if adopted_at is None or moment < adopted_at:
                    raise ValueError(
                        "cadence tick timestamp precedes the "
                        "adopted checkpoint; refusing backdated "
                        "history")
                baseline = {
                    name: {"length": c["length"],
                           "head_hash": c["head_hash"],
                           "absent": c["absent"]}
                    for name, c in adopted["stores"].items()}
                results: list[dict] = []
                if self.policy.anchor \
                        and adopt_seq not in derived.anchored_seqs:
                    results.append(self._publish(adopted))
                status = self._anchor_status(results)
                outcome = "reconciled" if status not in (
                    "failed", "submitted-unconfirmed") \
                    else "reconciled_anchor_failed"
                self._append_run(
                    moment, outcome=outcome, reason="reconciled",
                    seq=adopt_seq, cp_hash=adopted["hash"],
                    stores=baseline, growth=0, elapsed=None,
                    anchor_status=status, anchor_results=results,
                    reconciled_seq=adopt_seq)
            return TickResult(
                outcome=outcome, reason="reconciled",
                checkpoint_seq=file_seq,
                checkpoint_hash=files[file_seq]["hash"],
                anchor_status=status, reconciled_seq=file_seq,
                detail="adopted checkpoint file(s) the state did "
                       "not know (crash reconciliation); no "
                       "duplicate seq minted")

        # Retry pending anchors first, oldest first. A failure
        # stops the queue for this tick but never blocks a due
        # checkpoint below.
        pending = list(derived.pending_anchors)
        if self.policy.anchor and pending:
            for seq, _hash in pending:
                result = self._publish(files[seq])
                anchor_results.append(result)
                if result["status"] in ("failed",
                                        "submitted-unconfirmed"):
                    break
            pending = [(s, h) for s, h in pending
                       if s not in {r["seq"] for r in anchor_results
                                    if r["status"] in (
                                        "anchored", "published")}]

        baseline = derived.baseline_stores
        growth = 0
        changed = False
        for name, commit in commits.items():
            base = baseline.get(name)
            if base is None:
                changed = True
                growth += commit["length"]
                continue
            if commit != base:
                changed = True
            growth += max(0, commit["length"] - base["length"])
        if set(commits) != set(baseline) and baseline:
            changed = True
        reference = derived.last_checkpoint_at \
            or derived.first_seen_at
        elapsed = (moment - reference).total_seconds() \
            if reference is not None else None

        growth_due = self.policy.every_n_records is not None \
            and growth >= self.policy.every_n_records
        time_due = self.policy.every_seconds is not None \
            and elapsed is not None \
            and elapsed >= self.policy.every_seconds
        if not growth_due and not time_due:
            if anchor_results:
                failed = any(r["status"] in (
                    "failed", "submitted-unconfirmed")
                    for r in anchor_results)
                outcome = "anchor_retry_failed" if failed \
                    else "anchor_retry"
                status = self._anchor_status(anchor_results)
                self._append_run(
                    moment, outcome=outcome, reason="anchor_retry",
                    seq=derived.last_checkpoint_seq,
                    cp_hash=derived.last_checkpoint_hash,
                    stores=commits, growth=growth, elapsed=elapsed,
                    anchor_status=status,
                    anchor_results=anchor_results,
                    reconciled_seq=None)
                return TickResult(
                    outcome=outcome, reason="anchor_retry",
                    checkpoint_seq=derived.last_checkpoint_seq,
                    checkpoint_hash=derived.last_checkpoint_hash,
                    growth=growth, elapsed_seconds=elapsed,
                    anchor_status=status,
                    detail="pending anchor retried; no checkpoint "
                           "due")
            self._append_run(
                moment, outcome="skipped", reason="none",
                seq=derived.last_checkpoint_seq,
                cp_hash=derived.last_checkpoint_hash,
                stores=commits, growth=growth, elapsed=elapsed,
                anchor_status="not_applicable",
                anchor_results=[], reconciled_seq=None)
            return TickResult(
                outcome="skipped", reason="none",
                checkpoint_seq=derived.last_checkpoint_seq,
                checkpoint_hash=derived.last_checkpoint_hash,
                growth=growth, elapsed_seconds=elapsed,
                detail="not due: growth and elapsed below policy")

        if not lock.still_owned():
            raise ValueError(
                "cadence lock lost before checkpoint creation; "
                "aborting tick instead of racing the new holder")
        seq = state_seq + 1
        prev = files.get(state_seq) if state_seq else None
        checkpoint, _stores = checkpoint_workspace(
            self.root, seq=seq, prev_checkpoint=prev,
            expected_stores=self.expected_stores,
            created_at=_iso(moment), **self._signer)
        self._write_checkpoint_file(checkpoint)
        heartbeat = time_due and not changed and not growth_due
        if self.policy.anchor:
            anchor_results.append(self._publish(checkpoint))
        status = self._anchor_status(anchor_results) \
            if self.policy.anchor else "disabled"
        base_outcome = "heartbeat" if heartbeat else "checkpointed"
        outcome = base_outcome + "_anchor_failed" \
            if status in ("failed", "submitted-unconfirmed") \
            else base_outcome
        reason = "growth+time" if growth_due and time_due \
            else "growth" if growth_due else "time"
        # Baseline is what the checkpoint actually committed to,
        # not the pre-check snapshot (stores may have grown
        # between the due decision and checkpoint creation).
        committed = {
            name: {"length": c["length"],
                   "head_hash": c["head_hash"],
                   "absent": c["absent"]}
            for name, c in checkpoint["stores"].items()}
        self._append_run(
            moment, outcome=outcome, reason=reason, seq=seq,
            cp_hash=checkpoint["hash"], stores=committed,
            growth=growth, elapsed=elapsed, anchor_status=status,
            anchor_results=anchor_results, reconciled_seq=None)
        signed = checkpoint["signer"] is not None
        return TickResult(
            outcome=outcome, reason=reason, checkpoint_seq=seq,
            checkpoint_hash=checkpoint["hash"], growth=growth,
            elapsed_seconds=elapsed, anchor_status=status,
            detail=("heartbeat checkpoint (time due, no store "
                    "change)" if heartbeat else
                    "checkpoint minted")
            + ("" if signed else "; UNSIGNED checkpoint "
                                 "(no signer configured)"))

    def _anchor_status(self, results: list[dict]) -> str:
        if not results:
            return "disabled" if not self.policy.anchor \
                else "not_applicable"
        statuses = {r["status"] for r in results}
        for status in ("failed", "submitted-unconfirmed",
                       "anchored", "published"):
            if status in statuses:
                return status
        return "not_applicable"

    def _append_run(self, moment, *, outcome, reason, seq, cp_hash,
                    stores, growth, elapsed, anchor_status,
                    anchor_results, reconciled_seq) -> None:
        self._log.append({
            "type": "run", "at": _iso(moment), "outcome": outcome,
            "reason": reason, "checkpoint_seq": seq,
            "checkpoint_hash": cp_hash, "stores": stores,
            "growth": growth, "elapsed_seconds": elapsed,
            "anchor_status": anchor_status,
            "anchor_results": anchor_results,
            "reconciled_seq": reconciled_seq,
        })
