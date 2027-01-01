"""Automatic checkpoint + anchor cadence (audit residual M8,
hardened after the 8900ae7 REJECT audit, findings F1-F15).

Checkpointing used to be a manual API/CLI act: the verifiable
ledger only lived if the operator remembered to checkpoint and
anchor. ``CadenceRunner`` closes that gap with a policy --
checkpoint every N new records and/or every T seconds, optionally
anchor each checkpoint -- that an external scheduler invokes.
This is a runner, not a daemon: cron/systemd own the clock, this
module owns the decision and the bookkeeping.

Semantics, fail-closed throughout:

- Due by growth and/or time (heartbeat labelled, never disguised
  as growth). Elapsed is measured from the last checkpoint's
  *creation* time (or first observation), never from the last
  tick and never reset by adopting an orphan (F8). A skipped
  tick does not advance the monotonic baseline, and a tick
  timestamp beyond ``max_future_skew_seconds`` ahead of the wall
  clock is refused unrecorded, so one skewed tick cannot wedge
  later ticks (F13).
- State is a hash-chained append-only JSONL run history. Replay
  re-derives checkpoints, claimed anchor results, attempt counts
  and the pending queue; malformed histories raise ``ValueError``
  (F15), never a leaked ``TypeError``. State capacity is checked
  before any publish: a capped state fails closed without
  spending, with a loud operator-rotation message (archive the
  state and checkpoint directory together and start a fresh
  workspace chain; there is no silent compaction, which would
  destroy the anchored-seq memory) (F6).
- Orphan adoption (crash between checkpoint file write and state
  save) is bound to the configured signer (F1): an orphan must
  be signed by exactly the configured key (fingerprint and
  identity id; a rotation proof is required when the signer
  changed vs the predecessor), its store commits must be
  continuous with the predecessor (no added store, drops only
  via matching retirement records, lengths monotonic) and
  consistent with the current workspace (every committed length
  is a prefix of the current store with matching head/merkle
  root). Unsigned, wrong-signer or fabricated orphans are
  refused loudly before anything is published or baselined.
  A runner with no signer configured refuses orphans too, unless
  the operator explicitly passes ``accept_unsigned_orphans=True``
  (labelled in the tick detail and the state event); that opt-in
  accepts *unsigned* orphans only, never a stranger's signature.
- Anchoring is optional and provider-injected, bounded per tick
  by ``max_publishes_per_tick`` with the remainder queued and
  labelled (F2), always in checkpoint seq order across pending
  retries, adopted orphans and the new mint (F8). Every publish
  result is appended to state immediately, before any later
  failure point such as a due mint (F5). A poisoned pending
  anchor does not starve later seqs: failures continue past,
  attempt counts persist, retries back off when configured, and
  after ``max_anchor_attempts`` failures a seq is exhausted and
  labelled instead of retried forever (F7). Enabling anchoring
  queues previously unanchored checkpoints instead of silently
  skipping them (F9).
- ``anchored`` is recorded only for the exact recognised
  ``SolanaAnchorProvider`` class with cryptographically verified
  anchor evidence (F3). A duck-typed ``publish_record`` claiming
  ``anchored`` is recorded ``published_unverified`` and stays
  pending; a generic ``publish`` returning the hash is
  ``published``. Neither earns on-chain credit here;
  verify_bundle remains the credit authority.
- Anchored/published status replayed from the unsigned state
  file is *state-claimed*, labelled as such in every tick result
  (F4). When the provider offers ``fetch``/``fetch_record`` the
  claim is re-verified before it suppresses a retry: a fetch
  proving absence re-queues the seq, an inconclusive fetch is
  labelled unverified and spends nothing that tick. A provider
  with no fetch surface cannot re-verify, so its state-claimed
  seqs suppress retries under that label -- the disclosed
  residual of an unsigned state file.
- Every supplied anchor/signer option takes effect or is refused
  at construction (F10): ``anchor_keypair`` without
  ``policy.anchor``, provider+keypair together, signer/identity
  options without their keypair/registry, and rotation/retire
  passthroughs are all validated up front. ``retire_stores`` and
  ``rotation_prev_keypair`` pass through to checkpoint creation
  so coverage retirement and signer rotation are configurable
  through cadence (F14); coverage *expansion* vs the previous
  checkpoint remains impossible by checkpoint design and fails
  loudly at mint time with that explanation.
- Ticks are serialised by a kernel flock on the lockfile
  (audit A1/A2): a paused holder cannot be stale-stolen into a
  double publish, release is fd close and cannot orphan a
  successor, and ownership is revalidated (fencing) before
  every publish and state append. A concurrent tick returns
  ``locked`` and records nothing.

Honest limits: cadence state is not itself a checkpointed store
(circular); its hash chain is tamper-evident against an
externally stored anchor, and the anchored checkpoint hashes
are the external commitment. Growth counts records, not
importance. Mainnet stays behind the Solana provider's existing
double acknowledgement; no cadence path enables it.
"""
from __future__ import annotations

import fcntl
import math
import os
import re
import secrets
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ._eventlog import EventLog, check_chain_record
from .checkpoint import (checkpoint_hash, checkpoint_workspace,
                         collect_workspace_stores, load_checkpoint,
                         store_commit, validate_checkpoint_shape,
                         validate_records,
                         verify_checkpoint_signature)
from .gate import strict_json
from .identity import KeyPair
from .schema import GENESIS, canonical

try:  # read-only helpers from checkpoint (evidence/rotation)
    from .checkpoint import (_anchor_evidence_payload,
                             _rotation_signature_ok)
except Exception:  # pragma: no cover - older checkpoint module
    _anchor_evidence_payload = None
    _rotation_signature_ok = None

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
    "published_unverified", "failed", "submitted-unconfirmed",
})
_ANCHOR_RESULT_STATUSES = frozenset({
    "anchored", "published", "published_unverified", "failed",
    "submitted-unconfirmed",
})
_EVENT_KEYS = {
    "type", "at", "outcome", "reason", "checkpoint_seq",
    "checkpoint_hash", "stores", "growth", "elapsed_seconds",
    "anchor_status", "anchor_results", "reconciled_seq",
    "seq", "prev_hash", "hash",
}
_EVENT_OPTIONAL_KEYS = {"checkpoint_created_at", "detail"}
_RESULT_KEYS = {"seq", "checkpoint_hash", "status", "detail"}
_RESULT_OPTIONAL_KEYS = {"attempt", "evidence_verified"}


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


def _bounded_number(value, *, lo, hi, exclusive_lo=False):
    """Finite number within bounds; huge ints raise ValueError,
    never OverflowError (audit A10)."""
    if type(value) not in (int, float) or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except OverflowError:
        return None
    if not math.isfinite(number):
        return None
    if number < lo or (exclusive_lo and number == lo) or number > hi:
        return None
    return number


def _name_tuple(value, what):
    """Store-name collection: tuple/list/set of unique non-empty
    strings. A bare string is refused, never char-split (A10)."""
    if isinstance(value, str) or not isinstance(
            value, (tuple, list, set, frozenset)):
        raise ValueError(f"{what} must be a collection of store names")
    names = tuple(value)
    if not all(isinstance(n, str) and n for n in names) \
            or len(set(names)) != len(names):
        raise ValueError(f"{what} must be unique store names")
    return names


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat()


@dataclass(frozen=True)
class CadencePolicy:
    """When to checkpoint. At least one trigger is required.

    ``every_n_records`` / ``every_seconds``: growth / time
    triggers. ``anchor``: publish via the runner's provider.
    ``max_publishes_per_tick`` bounds anchor spend per tick (F2);
    ``max_anchor_attempts`` bounds failed/unverified retries per
    checkpoint before it is labelled exhausted (F7);
    ``anchor_retry_backoff_seconds`` is the base exponential
    backoff between failed attempts of one seq (0 = retry next
    tick, the historical behaviour)."""

    every_n_records: int | None = None
    every_seconds: float | None = None
    anchor: bool = False
    max_publishes_per_tick: int = 5
    max_anchor_attempts: int = 10
    anchor_retry_backoff_seconds: float = 0.0

    def __post_init__(self):
        if self.every_n_records is not None and (
                type(self.every_n_records) is not int
                or not 1 <= self.every_n_records <= 10**9):
            raise ValueError(
                "every_n_records must be a positive int or None")
        if self.every_seconds is not None and _bounded_number(
                self.every_seconds, lo=0, hi=10**9,
                exclusive_lo=True) is None:
            raise ValueError(
                "every_seconds must be a positive number or None")
        if type(self.anchor) is not bool:
            raise ValueError("anchor must be a bool")
        if type(self.max_publishes_per_tick) is not int \
                or not 1 <= self.max_publishes_per_tick <= 10**6:
            raise ValueError(
                "max_publishes_per_tick must be a positive int")
        if type(self.max_anchor_attempts) is not int \
                or not 1 <= self.max_anchor_attempts <= 10**6:
            raise ValueError(
                "max_anchor_attempts must be a positive int")
        if _bounded_number(
                self.anchor_retry_backoff_seconds,
                lo=0, hi=10**9) is None:
            raise ValueError(
                "anchor_retry_backoff_seconds must be a "
                "non-negative number")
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
    # F2/F4/F7 labels, machine-readable as well as in detail.
    queued_anchor_seqs: tuple = ()
    state_claimed_anchored_seqs: tuple = ()
    exhausted_anchor_seqs: tuple = ()
    anchor_attempts: dict = field(default_factory=dict)


@dataclass
class _Derived:
    first_seen_at: datetime | None = None
    last_run_at: datetime | None = None  # last non-skipped run
    last_recorded_at: datetime | None = None
    last_checkpoint_seq: int | None = None
    last_checkpoint_hash: str | None = None
    last_checkpoint_at: datetime | None = None  # creation time
    baseline_stores: dict = field(default_factory=dict)
    checkpoint_hashes: dict = field(default_factory=dict)
    anchored_seqs: set = field(default_factory=set)  # claimed
    published_seqs: set = field(default_factory=set)  # claimed
    published_unverified_seqs: set = field(default_factory=set)
    pending_anchors: list = field(default_factory=list)
    attempts: dict = field(default_factory=dict)
    failures: dict = field(default_factory=dict)
    last_failure_at: dict = field(default_factory=dict)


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
    anything semantically impossible (tamper fails closed).
    Every malformed shape raises ValueError (F15)."""
    try:
        return _replay_inner(records)
    except ValueError:
        raise
    except (TypeError, KeyError, AttributeError, IndexError) \
            as exc:
        raise ValueError(
            f"cadence history malformed: {type(exc).__name__}: "
            f"{exc}") from exc


def _replay_inner(records) -> _Derived:
    if not isinstance(records, list):
        raise ValueError("cadence history must be a list")
    derived = _Derived()
    prev_hash = GENESIS
    pending: dict[int, str] = {}
    for index, record in enumerate(records, start=1):
        if not isinstance(record, dict):
            raise ValueError("cadence record must be an object")
        keys = set(record)
        if not _EVENT_KEYS <= keys \
                or not keys <= _EVENT_KEYS | _EVENT_OPTIONAL_KEYS:
            raise ValueError(
                "cadence record keys malformed: "
                f"{sorted(keys)}")
        # check_chain_record wants the exact key set present.
        check_chain_record(record, index, prev_hash,
                           keys, "cadence")
        prev_hash = record["hash"]
        if record["type"] != "run":
            raise ValueError("cadence record type must be 'run'")
        at = _parse_iso(record["at"])
        if at is None:
            raise ValueError("cadence run timestamp malformed")
        outcome, reason = record["outcome"], record["reason"]
        if not isinstance(outcome, str) \
                or outcome not in _OUTCOMES \
                or not isinstance(reason, str) \
                or reason not in _REASONS:
            raise ValueError("cadence outcome/reason unrecognised")
        if not isinstance(record["anchor_status"], str) \
                or record["anchor_status"] not in _ANCHOR_STATUSES:
            raise ValueError("cadence anchor_status unrecognised")
        if "detail" in record \
                and not isinstance(record["detail"], str):
            raise ValueError("cadence detail malformed")
        created_at = None
        if record.get("checkpoint_created_at") is not None:
            created_at = _parse_iso(
                record["checkpoint_created_at"])
            if created_at is None:
                raise ValueError(
                    "cadence checkpoint_created_at malformed")
        # F13: skipped runs never advance (or poison) the
        # monotonic baseline; non-skipped runs are monotonic.
        if outcome != "skipped":
            if derived.last_run_at is not None \
                    and at < derived.last_run_at:
                raise ValueError(
                    "cadence run timestamps go backwards")
            derived.last_run_at = at
        derived.last_recorded_at = at
        if derived.first_seen_at is None \
                or at < derived.first_seen_at:
            derived.first_seen_at = at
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
                                or not isinstance(cp_hash, str)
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
            # F8: baseline time is checkpoint creation, not the
            # adoption/tick moment (legacy events: the run time).
            derived.last_checkpoint_at = created_at or at
            derived.baseline_stores = record["stores"]
            derived.checkpoint_hashes[seq] = cp_hash
            if record["anchor_status"] in (
                    "failed", "submitted-unconfirmed",
                    "published_unverified"):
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
            if not isinstance(result, dict):
                raise ValueError("cadence anchor result malformed")
            rkeys = set(result)
            if not _RESULT_KEYS <= rkeys or not rkeys <= \
                    _RESULT_KEYS | _RESULT_OPTIONAL_KEYS:
                raise ValueError("cadence anchor result malformed")
            rseq = result["seq"]
            if type(rseq) is not int \
                    or derived.checkpoint_hashes.get(rseq) \
                    != result["checkpoint_hash"] \
                    or not isinstance(result["status"], str) \
                    or result["status"] \
                    not in _ANCHOR_RESULT_STATUSES \
                    or not isinstance(result["detail"], str):
                raise ValueError(
                    "cadence anchor result names an unknown or "
                    "mismatched checkpoint")
            if "attempt" in result and (
                    type(result["attempt"]) is not int
                    or result["attempt"] < 1):
                raise ValueError(
                    "cadence anchor attempt malformed")
            if "evidence_verified" in result and type(
                    result["evidence_verified"]) is not bool:
                raise ValueError(
                    "cadence evidence_verified malformed")
            derived.attempts[rseq] = \
                derived.attempts.get(rseq, 0) + 1
            # Latest result wins per seq: a state-claimed success
            # contradicted by a provider fetch (F4) is corrected
            # by the re-queued publish result appended after it,
            # so replay must accept that correction sequence.
            status = result["status"]
            if status == "anchored":
                derived.anchored_seqs.add(rseq)
                derived.published_seqs.discard(rseq)
                derived.published_unverified_seqs.discard(rseq)
                pending.pop(rseq, None)
            elif status == "published":
                derived.published_seqs.add(rseq)
                derived.anchored_seqs.discard(rseq)
                derived.published_unverified_seqs.discard(rseq)
                pending.pop(rseq, None)
            else:
                derived.anchored_seqs.discard(rseq)
                derived.published_seqs.discard(rseq)
                # A5: submitted-unconfirmed counts too; a poison
                # seq that never confirms is bounded like any
                # other non-confirming outcome.
                derived.failures[rseq] = \
                    derived.failures.get(rseq, 0) + 1
                derived.last_failure_at[rseq] = at
                if status == "published_unverified":
                    derived.published_unverified_seqs.add(rseq)
                pending[rseq] = result["checkpoint_hash"]
    derived.pending_anchors = sorted(pending.items())
    return derived


class _TickLock:
    """Kernel flock ownership (audit A1/A2): the lock is held
    by an open fd, so a paused holder cannot be stale-stolen
    into a double publish and release (close) cannot orphan a
    successor. The lock file itself is never unlinked (the
    flock/unlink race would let two holders in); its content
    is an observability token only. ``stale_seconds`` now only
    paces the heartbeat mtime refresh."""

    def __init__(self, path: Path, *, stale_seconds: float):
        self.path = path
        self.stale_seconds = stale_seconds
        self.token = secrets.token_hex(16)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._fd: int | None = None

    def _content(self) -> bytes:
        return canonical({
            "token": self.token, "pid": os.getpid(),
            "acquired_at": _iso(datetime.now(timezone.utc)),
        }).encode("utf-8")

    def acquire(self) -> bool:
        if self.path.is_symlink() or self.path.parent.is_symlink():
            raise ValueError("cadence lock path symlink refused")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.path,
                     os.O_RDWR | os.O_CREAT
                     | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            return False
        try:
            os.ftruncate(fd, 0)
            os.lseek(fd, 0, os.SEEK_SET)
            os.write(fd, self._content())
            os.fsync(fd)
        except BaseException:
            os.close(fd)
            raise
        self._fd = fd
        self._start_heartbeat()
        return True

    def _start_heartbeat(self) -> None:
        interval = max(0.05, min(30.0, self.stale_seconds / 3))

        def beat():
            while not self._stop.wait(interval):
                if self._fd is None:
                    return
                try:
                    os.utime(self._fd)
                except OSError:
                    return

        self._thread = threading.Thread(
            target=beat, daemon=True, name="cadence-lock-heartbeat")
        self._thread.start()

    def still_owned(self) -> bool:
        if self._fd is None:
            return False
        try:
            held = os.fstat(self._fd)
            at_path = self.path.stat()
            if (held.st_ino, held.st_dev) != \
                    (at_path.st_ino, at_path.st_dev):
                return False
            raw = self.path.read_bytes()
            token = strict_json(raw).get("token")
        except (OSError, ValueError, AttributeError):
            return False
        return token == self.token

    def release(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None
        if self._fd is not None:
            # Mark released for observability, then close: the
            # kernel drops the flock. File stays (see class
            # docstring); a successor's lock is never touched.
            try:
                if self.still_owned():
                    os.ftruncate(self._fd, 0)
                    os.lseek(self._fd, 0, os.SEEK_SET)
                    os.write(self._fd, canonical({
                        "token": self.token, "pid": os.getpid(),
                        "released_at": _iso(
                            datetime.now(timezone.utc)),
                    }).encode("utf-8"))
                    os.fsync(self._fd)
            except OSError:
                pass
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None


class CadenceRunner:
    """Policy-driven checkpoint/anchor runner over a workspace.

    ``root`` holds the known workspace stores. State defaults to
    ``root/cadence-state.jsonl``, checkpoint files to
    ``root/checkpoints/``. Signing options pass through to
    checkpoint_workspace; unsigned checkpoints are minted only
    when no signer is supplied and are labelled unsigned.
    ``retire_stores`` / ``rotation_prev_keypair`` pass through to
    checkpoint creation (F14). ``accept_unsigned_orphans`` is the
    explicit, labelled opt-in to adopt unsigned crash orphans
    (F1); without it (and without a matching signer) orphans are
    refused. ``max_future_skew_seconds`` bounds tick timestamps
    ahead of the wall clock (F13)."""

    def __init__(self, root, policy: CadencePolicy, *,
                 state_path=None, checkpoint_dir=None,
                 anchor_provider=None, anchor_keypair=None,
                 signer_keypair=None, signer_id=None,
                 identity_registry=None,
                 expected_registry_anchor=None,
                 expected_genesis_fingerprint=None,
                 accept_unanchored_identity: bool = False,
                 expected_stores=None, clock=None,
                 lock_stale_seconds: float = 600.0,
                 retire_stores=(), rotation_prev_keypair=None,
                 accept_unsigned_orphans: bool = False,
                 max_future_skew_seconds: float = 300.0):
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
        if _bounded_number(lock_stale_seconds, lo=0, hi=10**9,
                           exclusive_lo=True) is None:
            raise ValueError("lock_stale_seconds must be positive")
        self.lock_stale_seconds = float(lock_stale_seconds)
        if _bounded_number(max_future_skew_seconds, lo=0,
                           hi=10**9) is None:
            raise ValueError(
                "max_future_skew_seconds must be non-negative")
        self.max_future_skew_seconds = float(
            max_future_skew_seconds)
        if type(accept_unsigned_orphans) is not bool:
            raise ValueError(
                "accept_unsigned_orphans must be a bool")
        self.accept_unsigned_orphans = accept_unsigned_orphans
        if clock is not None and not callable(clock):
            raise ValueError("clock must be callable")
        if expected_stores is not None:
            expected_stores = _name_tuple(
                expected_stores, "expected_stores")
            if not expected_stores:
                raise ValueError(
                    "expected_stores must be non-empty store "
                    "names or None")
        self.expected_stores = expected_stores
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        # F10/F14: validate every supplied option at construction.
        if signer_keypair is not None and not isinstance(
                signer_keypair, KeyPair):
            raise ValueError("signer_keypair must be a KeyPair")
        if signer_keypair is not None and (
                not isinstance(signer_id, str) or not signer_id):
            raise ValueError(
                "signer_id required when signer_keypair supplied")
        if signer_keypair is None and signer_id is not None:
            raise ValueError(
                "signer_id supplied without signer_keypair; "
                "refusing to silently ignore it")
        if identity_registry is not None \
                and signer_keypair is None:
            raise ValueError(
                "identity_registry supplied without "
                "signer_keypair; refusing to silently ignore it")
        if type(accept_unanchored_identity) is not bool:
            raise ValueError(
                "accept_unanchored_identity must be a bool")
        if identity_registry is None and (
                expected_registry_anchor is not None
                or expected_genesis_fingerprint is not None
                or accept_unanchored_identity):
            raise ValueError(
                "identity pin/accept options supplied without an "
                "identity_registry; refusing to silently ignore "
                "them")
        if rotation_prev_keypair is not None:
            if not isinstance(rotation_prev_keypair, KeyPair):
                raise ValueError(
                    "rotation_prev_keypair must be a KeyPair")
            if signer_keypair is None:
                raise ValueError(
                    "rotation_prev_keypair supplied without a "
                    "new signer_keypair; refusing to silently "
                    "ignore it")
            if rotation_prev_keypair.fingerprint \
                    == signer_keypair.fingerprint:
                raise ValueError(
                    "rotation_prev_keypair is the same key as "
                    "signer_keypair; no rotation to prove")
        retire = _name_tuple(
            retire_stores if retire_stores is not None else (),
            "retire_stores")
        self.retire_stores = retire
        self.rotation_prev_keypair = rotation_prev_keypair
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
        if not policy.anchor and anchor_provider is not None:
            raise ValueError(
                "anchor_provider supplied but policy.anchor is "
                "False; refusing to silently ignore it")
        if not policy.anchor and anchor_keypair is not None:
            raise ValueError(
                "anchor_keypair supplied but policy.anchor is "
                "False; refusing to silently ignore it (set "
                "CadencePolicy(anchor=True) to anchor)")
        if policy.anchor and anchor_provider is not None \
                and anchor_keypair is not None:
            raise ValueError(
                "both anchor_provider and anchor_keypair "
                "supplied; refusing to silently ignore one")
        if policy.anchor and anchor_provider is None:
            if anchor_keypair is None:
                raise ValueError(
                    "policy.anchor=True needs an anchor_provider "
                    "or an anchor_keypair (Solana devnet default); "
                    "refusing to pretend anchoring is configured")
            from .solana_anchor import SolanaAnchorProvider
            self.anchor_provider = SolanaAnchorProvider(
                keypair=anchor_keypair)
        if self.anchor_provider is not None and not (
                callable(getattr(self.anchor_provider,
                                 "publish_record", None))
                or callable(getattr(self.anchor_provider,
                                    "publish", None))):
            raise ValueError(
                "anchor_provider has no publish/publish_record; "
                "refusing a provider that cannot anchor")
        self._verified_anchored: set = set()  # (seq, hash) F4 cache
        self._active_lock = None  # fencing token during tick (A1)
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

    # -- F1 orphan adoption validation --------------------------------
    def _validate_orphan(self, orphan: dict, prev: dict | None,
                         stores: dict, moment: datetime) -> str:
        """Refuse (ValueError) any orphan the configured signer
        could not have minted over this workspace; return a
        label describing the accepted basis."""
        seq = orphan["seq"]
        created = _parse_iso(orphan["created_at"])
        if created is None or moment < created:
            raise ValueError(
                f"cadence orphan checkpoint seq {seq} created_at "
                "is malformed or after the tick; refusing "
                "adoption (never anchored or baselined)")
        if prev is not None:
            prev_created = _parse_iso(prev["created_at"])
            if prev_created is None or created < prev_created:
                raise ValueError(
                    f"cadence orphan checkpoint seq {seq} "
                    "created_at precedes its predecessor; "
                    "refusing adoption")
        signer = orphan["signer"]
        configured = self._signer["signer_keypair"]
        label = None
        if signer is None:
            if not self.accept_unsigned_orphans:
                raise ValueError(
                    f"cadence orphan checkpoint seq {seq} is "
                    "UNSIGNED and accept_unsigned_orphans is not "
                    "set; refusing adoption (never anchored or "
                    "baselined). Configure the signer that minted "
                    "it, or explicitly accept unsigned orphans.")
            label = ("UNSIGNED orphan accepted by explicit "
                     "accept_unsigned_orphans opt-in")
        else:
            if configured is None:
                raise ValueError(
                    f"cadence orphan checkpoint seq {seq} is "
                    "signed but no signer is configured to bind "
                    "it to; refusing adoption (never anchored or "
                    "baselined). Configure signer_keypair/"
                    "signer_id for the minting signer.")
            allowed = {configured.fingerprint}
            if self.rotation_prev_keypair is not None:
                allowed.add(
                    self.rotation_prev_keypair.fingerprint)
            if signer["fingerprint"] not in allowed:
                raise ValueError(
                    f"cadence orphan checkpoint seq {seq} signer "
                    "fingerprint does not match the configured "
                    "signer; refusing adoption (never anchored "
                    "or baselined)")
            if signer["fingerprint"] == configured.fingerprint \
                    and signer["identity_id"] \
                    != self._signer["signer_id"]:
                raise ValueError(
                    f"cadence orphan checkpoint seq {seq} signer "
                    "identity_id does not match the configured "
                    "signer_id; refusing adoption")
            if not verify_checkpoint_signature(orphan):
                raise ValueError(
                    f"cadence orphan checkpoint seq {seq} "
                    "signature does not verify; refusing adoption")
            registry = self._signer["identity_registry"]
            if registry is not None and signer["fingerprint"] \
                    != configured.fingerprint:
                # A9: rotation-predecessor orphan identity_id is
                # bound too: it must name a registry identity
                # holding exactly this fingerprint, or be the
                # configured identity itself (key rotated).
                if signer["identity_id"] != self._signer["signer_id"]:
                    try:
                        pred_identity = registry.get(
                            signer["identity_id"])
                    except Exception as exc:
                        raise ValueError(
                            f"cadence orphan seq {seq}: identity "
                            f"registry check failed: {exc}") from exc
                    if pred_identity is None \
                            or pred_identity.fingerprint \
                            != signer["fingerprint"] \
                            or "checkpoint_sign" \
                            not in pred_identity.scopes:
                        raise ValueError(
                            f"cadence orphan checkpoint seq {seq} "
                            "predecessor signer identity_id is "
                            "not bound to its fingerprint in the "
                            "configured registry; refusing "
                            "adoption")
            if registry is not None and signer["fingerprint"] \
                    == configured.fingerprint:
                try:
                    if self._signer["expected_registry_anchor"] \
                            is not None or self._signer[
                                "expected_genesis_fingerprint"] \
                            is not None:
                        registry.check_expected(
                            expected_anchor=self._signer[
                                "expected_registry_anchor"],
                            expected_genesis_fingerprint=
                            self._signer[
                                "expected_genesis_fingerprint"])
                    identity = registry.get(
                        self._signer["signer_id"])
                except Exception as exc:
                    raise ValueError(
                        f"cadence orphan seq {seq}: identity "
                        f"registry check failed: {exc}") from exc
                if identity is None \
                        or identity.status != "active" \
                        or identity.fingerprint \
                        != signer["fingerprint"] \
                        or "checkpoint_sign" not in identity.scopes:
                    raise ValueError(
                        f"cadence orphan checkpoint seq {seq} "
                        "signer is not an active checkpoint_sign "
                        "identity in the configured registry; "
                        "refusing adoption")
            label = "signed by the configured signer" \
                if signer["fingerprint"] \
                == configured.fingerprint else \
                "signed by the configured rotation predecessor"
        # Signer continuity vs predecessor (rotation proof).
        if prev is not None and prev["signer"] is not None \
                and signer is not None \
                and signer["fingerprint"] \
                != prev["signer"]["fingerprint"]:
            rotation = orphan["signer_rotation"]
            ok = rotation is not None \
                and rotation.get("prev_fingerprint") \
                == prev["signer"]["fingerprint"] \
                and _rotation_signature_ok is not None \
                and _rotation_signature_ok(orphan)
            if not ok:
                raise ValueError(
                    f"cadence orphan checkpoint seq {seq} signer "
                    "changed vs predecessor without a valid "
                    "rotation proof; refusing adoption")
            label += " (signer rotation proof verified)"
        # Store continuity vs predecessor.
        orphan_stores = orphan["stores"]
        if prev is None:
            if set(orphan_stores) != set(stores):
                raise ValueError(
                    f"cadence orphan checkpoint seq {seq} "
                    "coverage does not match the workspace "
                    "stores; refusing adoption")
        else:
            added = set(orphan_stores) - set(prev["stores"])
            if added:
                raise ValueError(
                    f"cadence orphan checkpoint seq {seq} adds "
                    f"stores vs predecessor {sorted(added)} "
                    "(coverage may only shrink via retirement); "
                    "refusing adoption")
            retired = {e["store"]: e
                       for e in orphan["retired_stores"]}
            for name in sorted(set(prev["stores"])
                               - set(orphan_stores)):
                entry = retired.get(name)
                prev_commit = prev["stores"][name]
                if entry is None \
                        or entry["prev_length"] \
                        != prev_commit["length"] \
                        or entry["prev_head_hash"] \
                        != prev_commit["head_hash"]:
                    raise ValueError(
                        f"cadence orphan checkpoint seq {seq} "
                        f"drops store {name!r} without a matching "
                        "retirement record; refusing adoption")
            for name, entry in retired.items():
                prev_commit = prev["stores"].get(name)
                if prev_commit is None \
                        or entry["prev_length"] \
                        != prev_commit["length"] \
                        or entry["prev_head_hash"] \
                        != prev_commit["head_hash"]:
                    raise ValueError(
                        f"cadence orphan checkpoint seq {seq} "
                        f"retirement record for {name!r} does not "
                        "match the predecessor; refusing adoption")
            for name, commit in orphan_stores.items():
                if commit["length"] \
                        < prev["stores"][name]["length"]:
                    raise ValueError(
                        f"cadence orphan checkpoint seq {seq} "
                        f"store {name!r} length regresses vs "
                        "predecessor (truncation); refusing "
                        "adoption")
        # Consistency with the current workspace: every commit
        # must be an exact prefix of the current store.
        for name, commit in orphan_stores.items():
            if name not in stores:
                raise ValueError(
                    f"cadence orphan checkpoint seq {seq} covers "
                    f"store {name!r} absent from the workspace "
                    "collection; refusing adoption")
            records = stores[name]
            if records is None:
                if commit["length"] != 0:
                    raise ValueError(
                        f"cadence orphan checkpoint seq {seq} "
                        f"store {name!r} commits "
                        f"{commit['length']} records but the "
                        "store file is absent; refusing adoption")
                continue
            if commit["length"] > len(records):
                raise ValueError(
                    f"cadence orphan checkpoint seq {seq} store "
                    f"{name!r} commits length "
                    f"{commit['length']} beyond the workspace "
                    f"length {len(records)} (fabricated or "
                    "truncated workspace); refusing adoption")
            prefix = store_commit(
                records[:commit["length"]], name)
            if prefix["head_hash"] != commit["head_hash"] \
                    or prefix["merkle_root"] \
                    != commit["merkle_root"]:
                raise ValueError(
                    f"cadence orphan checkpoint seq {seq} store "
                    f"{name!r} head/root do not match the "
                    "workspace prefix; refusing adoption")
        return label

    # -- anchoring ------------------------------------------------------
    def _recognised_provider(self) -> bool:
        try:
            from .solana_anchor import SolanaAnchorProvider
        except Exception:
            return False
        return type(self.anchor_provider) is SolanaAnchorProvider

    def _evidence_verified(self, record, checkpoint) -> bool:
        if _anchor_evidence_payload is None \
                or not isinstance(record, dict):
            return False
        signer_fp = checkpoint["signer"]["fingerprint"] \
            if checkpoint["signer"] else None
        pubkey = getattr(self.anchor_provider,
                         "anchoring_pubkey_b58", None)
        if not isinstance(pubkey, str):
            return False
        if record.get("anchoring_pubkey") not in (None, pubkey):
            return False
        if record.get("signer_fingerprint") not in (None, signer_fp):
            return False
        return _anchor_evidence_payload(
            record, checkpoint, signer_fp, pubkey) is not None

    def _publish(self, checkpoint: dict, attempt: int) -> dict:
        """One anchor attempt; returns an anchor-result record.
        Provider failure is data, not an exception. ``anchored``
        requires the exact recognised provider plus verified
        evidence (F3); every other claim is labelled down."""
        provider = self.anchor_provider
        base = {"seq": checkpoint["seq"],
                "checkpoint_hash": checkpoint["hash"],
                "attempt": attempt, "evidence_verified": False}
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
                if status == "submitted-unconfirmed":
                    return {**base,
                            "status": "submitted-unconfirmed",
                            "detail": "submitted, not yet "
                                      "confirmed; will reconcile "
                                      "next tick"}
                if status != "anchored":
                    raise ValueError(
                        f"anchor provider status {status!r} is "
                        "not anchored")
                if self._recognised_provider():
                    evidence_record = record
                    if not self._evidence_verified(
                            evidence_record, checkpoint):
                        # Fresh confirms may carry no evidence;
                        # fetch the anchored record and verify
                        # its evidence before granting credit.
                        fetch_record = getattr(
                            provider, "fetch_record", None)
                        if callable(fetch_record):
                            fetched = fetch_record(
                                checkpoint["seq"])
                            if isinstance(fetched, dict) \
                                    and fetched.get(
                                        "checkpoint_hash") \
                                    == checkpoint["hash"]:
                                evidence_record = fetched
                    if self._evidence_verified(
                            evidence_record, checkpoint):
                        self._verified_anchored.add(
                            (checkpoint["seq"],
                             checkpoint["hash"]))
                        detail = "confirmed (recognised provider, " \
                                 "evidence verified)"
                        if evidence_record.get("tx_signature"):
                            detail += " tx=" + str(
                                evidence_record["tx_signature"])
                        if evidence_record.get("cluster"):
                            detail += " cluster=" + str(
                                evidence_record["cluster"])
                        return {**base, "status": "anchored",
                                "evidence_verified": True,
                                "detail": detail}
                    return {**base,
                            "status": "published_unverified",
                            "detail": "recognised provider "
                                      "claimed anchored but anchor "
                                      "evidence did not verify; "
                                      "NOT anchored credit, stays "
                                      "pending for re-verification"}
                return {**base, "status": "published_unverified",
                        "detail": "unrecognised provider claimed "
                                  "anchored without verified "
                                  "evidence; recorded "
                                  "published_unverified, NOT "
                                  "anchored credit, stays pending"}
            published = provider.publish(checkpoint)
            if published != checkpoint["hash"]:
                raise ValueError(
                    "anchor provider published a different hash")
            return {**base, "status": "published",
                    "detail": "provider publish returned the "
                              "checkpoint hash (generic provider; "
                              "on-chain credit is verify_bundle's "
                              "call)"}
        except Exception as exc:  # recorded, retried next tick
            return {**base, "status": "failed",
                    "detail": f"{type(exc).__name__}: {exc}"[:500]}

    def _verify_claimed(self, seq: int, checkpoint: dict):
        """F4: True = provider fetch confirms the state claim,
        False = fetch proves absence, None = no fetch surface or
        inconclusive (labelled, spends nothing)."""
        if (seq, checkpoint["hash"]) in self._verified_anchored:
            return True
        provider = self.anchor_provider
        fetch_record = getattr(provider, "fetch_record", None)
        fetch = getattr(provider, "fetch", None)
        try:
            if callable(fetch_record):
                record = fetch_record(seq)
                if record is None:
                    return False
                if not isinstance(record, dict) \
                        or record.get("checkpoint_hash") \
                        != checkpoint["hash"] \
                        or record.get("seq", seq) != seq:
                    return None
                # A8: a fetched record's own status decides; a
                # failed record proves absence, submitted is
                # inconclusive, neither confirms the claim.
                fetched_status = record.get("status")
                if fetched_status == "failed":
                    return False
                if fetched_status in ("submitted-unconfirmed",
                                      "published_unverified"):
                    return None
                if fetched_status not in (None, "anchored",
                                          "published"):
                    return None
                if self._recognised_provider():
                    if self._evidence_verified(record, checkpoint):
                        self._verified_anchored.add(
                            (seq, checkpoint["hash"]))
                        return True
                    return None
                return True
            if callable(fetch):
                fetched = fetch(seq)
                if fetched is None:
                    return False
                return True if fetched == checkpoint["hash"] \
                    else None
        except Exception:
            return None
        return None

    # -- the tick ---------------------------------------------------------
    def tick(self, now=None) -> TickResult:
        moment = self._resolve_now(now)
        # F13: bound future timestamps against the wall clock;
        # refused unrecorded, baseline unpoisoned.
        wall = datetime.now(timezone.utc)
        if moment > wall + timedelta(
                seconds=self.max_future_skew_seconds):
            raise ValueError(
                "cadence tick timestamp is more than "
                f"{self.max_future_skew_seconds:g}s ahead of the "
                "wall clock; refusing unrecorded (future-tick "
                "guard; raise max_future_skew_seconds only for a "
                "known-skewed clock)")
        lock = _TickLock(
            self.state_path.with_name(
                self.state_path.name + ".lock"),
            stale_seconds=self.lock_stale_seconds)
        if not lock.acquire():
            return TickResult(
                outcome="locked", reason="none",
                detail="another cadence tick holds the lock; "
                       "this tick recorded nothing")
        self._active_lock = lock
        try:
            return self._tick_locked(moment, lock)
        finally:
            self._active_lock = None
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

    def _state_slots(self) -> int:
        max_entries = getattr(self._log, "max_entries", 10_000)
        return max_entries - len(self._log.records)

    def _event_bytes_estimate(self, commits) -> int:
        """Upper-bound bytes one state event will occupy: the
        stores snapshot dominates, detail is capped at 1000
        chars, one anchor result is bounded. A7: reservation
        must cover every publish in the tick, not a flat 8KiB."""
        return len(canonical(commits).encode("utf-8")) + 4096

    def _check_state_capacity(self, events_needed: int,
                              per_event_bytes: int = 8192) -> None:
        """F6/A7: refuse before any publish/mint when the state
        cannot record this tick. Loud operator rotation, no
        silent compaction."""
        slots = self._state_slots()
        max_bytes = getattr(self._log, "max_store_bytes", None)
        size = self.state_path.stat().st_size \
            if self.state_path.exists() else 0
        if slots < events_needed or (
                max_bytes is not None
                and size + per_event_bytes
                * max(1, events_needed) > max_bytes):
            raise ValueError(
                "cadence state cap reached ("
                f"{len(self._log.records)} records, {slots} "
                "slots left); refusing before any publish or "
                "mint so nothing is spent unrecorded. Operator "
                "rotation: archive cadence-state.jsonl together "
                "with the checkpoints directory and start a "
                "fresh workspace chain; cadence never compacts "
                "or resets state silently")

    def _tick_locked(self, moment: datetime,
                     lock: _TickLock) -> TickResult:
        self._log = EventLog(
            self.state_path, label="cadence", replay=_replay)
        derived = self._derived()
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
        # A3: baseline stores and checkpoint creation time are
        # derived from the checkpoint FILE, never trusted from
        # the unsigned state. A forged state baseline (length
        # 999) or created_at (+3650d) cannot suppress/wedge
        # due decisions; disagreement is labelled.
        state_forgery_labels = []
        if state_seq and state_seq in files:
            file_cp = files[state_seq]
            file_baseline = {
                name: {"length": c["length"],
                       "head_hash": c["head_hash"],
                       "absent": c["absent"]}
                for name, c in file_cp["stores"].items()}
            if derived.baseline_stores != file_baseline:
                state_forgery_labels.append(
                    "state baseline disagrees with checkpoint "
                    f"file seq {state_seq}; baseline derived "
                    "from the file (state-claimed baseline "
                    "ignored)")
            derived.baseline_stores = file_baseline
            file_created = _parse_iso(file_cp["created_at"])
            if file_created is not None:
                if derived.last_checkpoint_at != file_created:
                    state_forgery_labels.append(
                        "state checkpoint_created_at disagrees "
                        f"with checkpoint file seq {state_seq}; "
                        "creation time derived from the file")
                derived.last_checkpoint_at = file_created
        if derived.last_run_at is not None \
                and moment < derived.last_run_at:
            raise ValueError(
                "cadence tick timestamp precedes the last "
                "recorded run; refusing backdated history "
                "(monotonic guard)")
        if derived.last_checkpoint_at is not None \
                and moment < derived.last_checkpoint_at:
            raise ValueError(
                "cadence tick timestamp precedes the last "
                "checkpoint creation; refusing backdated history")
        stores = collect_workspace_stores(
            self.root, expected_stores=self.expected_stores)
        commits = {}
        for name, records in stores.items():
            commit = store_commit(records, name)
            commits[name] = {
                "length": commit["length"],
                "head_hash": commit["head_hash"],
                "absent": commit["absent"]}

        # F1: validate every orphan before any append/publish.
        orphan_seqs = list(range(state_seq + 1, file_seq + 1))
        orphan_labels = {}
        if orphan_seqs:
            for name, records in stores.items():
                if records is not None:
                    errors = validate_records(records, name)
                    if errors:
                        raise ValueError(
                            "cadence workspace store "
                            f"{name!r} invalid, refusing orphan "
                            f"adoption: {errors[:3]}")
            for adopt_seq in orphan_seqs:
                prev = files.get(adopt_seq - 1) \
                    if adopt_seq > 1 else None
                orphan_labels[adopt_seq] = self._validate_orphan(
                    files[adopt_seq], prev, stores, moment)
        # F6/A7 preflight: adoption events + bounded publishes
        # + creation/result events, reserved at estimated event
        # size so no publish in this tick can go unrecorded.
        per_event = self._event_bytes_estimate(commits)
        worst_events = len(orphan_seqs) \
            + (self.policy.max_publishes_per_tick
               if self.policy.anchor else 0) + 2
        self._check_state_capacity(worst_events, per_event)

        labels: list[str] = list(state_forgery_labels)
        # Adopt orphans into state first (baseline durable before
        # any spend); anchoring joins the seq-ordered queue.
        for adopt_seq in orphan_seqs:
            adopted = files[adopt_seq]
            baseline = {
                name: {"length": c["length"],
                       "head_hash": c["head_hash"],
                       "absent": c["absent"]}
                for name, c in adopted["stores"].items()}
            self._append_run(
                moment, outcome="reconciled", reason="reconciled",
                seq=adopt_seq, cp_hash=adopted["hash"],
                stores=baseline, growth=0, elapsed=None,
                anchor_status="disabled" if not self.policy.anchor
                else "not_applicable",
                anchor_results=[], reconciled_seq=adopt_seq,
                checkpoint_created_at=adopted["created_at"],
                detail=f"adopted orphan seq {adopt_seq}: "
                       f"{orphan_labels[adopt_seq]}")
            derived.last_checkpoint_seq = adopt_seq
            derived.last_checkpoint_hash = adopted["hash"]
            derived.last_checkpoint_at = _parse_iso(
                adopted["created_at"])
            derived.baseline_stores = baseline
            derived.checkpoint_hashes[adopt_seq] = adopted["hash"]
            labels.append(
                f"adopted orphan seq {adopt_seq} "
                f"({orphan_labels[adopt_seq]})")
        last_seq = derived.last_checkpoint_seq or 0

        # Due decision vs the (possibly adopted) baseline; F8:
        # elapsed from checkpoint creation, not adoption.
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
        if elapsed is not None and elapsed < 0:
            elapsed = 0.0
        growth_due = self.policy.every_n_records is not None \
            and growth >= self.policy.every_n_records
        time_due = self.policy.every_seconds is not None \
            and elapsed is not None \
            and elapsed >= self.policy.every_seconds
        due = growth_due or time_due

        # Anchor queue in seq order (F8/F9): every known
        # checkpoint not claimed anchored/published, plus
        # state-claimed seqs a provider fetch contradicts (F4).
        queue: list[int] = []
        state_claimed: list[int] = []
        exhausted: list[int] = []
        backoff: list[int] = []
        if self.policy.anchor:
            claimed = sorted(derived.anchored_seqs
                             | derived.published_seqs)
            has_fetch = callable(getattr(
                self.anchor_provider, "fetch_record", None)) \
                or callable(getattr(
                    self.anchor_provider, "fetch", None))
            for seq in range(1, last_seq + 1):
                if seq in derived.anchored_seqs \
                        or seq in derived.published_seqs:
                    verdict = self._verify_claimed(
                        seq, files[seq]) if has_fetch else None
                    if verdict is False:
                        labels.append(
                            f"seq {seq} state-claimed anchored "
                            "but provider fetch proves no anchor; "
                            "re-queued (forged/stale state does "
                            "not suppress retry)")
                        queue.append(seq)
                    else:
                        state_claimed.append(seq)
                        if has_fetch and verdict is None:
                            labels.append(
                                f"seq {seq} state-claimed "
                                "anchored, provider fetch "
                                "inconclusive; labelled "
                                "unverified, no spend this tick")
                    continue
                if derived.failures.get(seq, 0) \
                        >= self.policy.max_anchor_attempts:
                    # A5: exhausted includes submitted-unconfirmed;
                    # a no-spend fetch can still confirm it.
                    if has_fetch and self._verify_claimed(
                            seq, files[seq]) is True:
                        state_claimed.append(seq)
                        labels.append(
                            f"seq {seq} confirmed by provider "
                            "fetch after exhausting attempts; "
                            "no further spend")
                    else:
                        exhausted.append(seq)
                    continue
                last_fail = derived.last_failure_at.get(seq)
                backoff_s = self.policy.anchor_retry_backoff_seconds
                if backoff_s > 0 and last_fail is not None:
                    wait = min(
                        backoff_s * (2 ** min(
                            derived.failures.get(seq, 1) - 1, 10)),
                        86400.0)
                    if moment < last_fail + timedelta(seconds=wait):
                        backoff.append(seq)
                        continue
                queue.append(seq)
            if state_claimed:
                labels.append(
                    "state-claimed anchored/published seqs "
                    f"{state_claimed} (unsigned state; not "
                    "re-verified credit)")
            if exhausted:
                labels.append(
                    f"anchor attempts exhausted for seqs "
                    f"{exhausted} after "
                    f"{self.policy.max_anchor_attempts} failures; "
                    "labelled, not retried (operator action "
                    "required)")
            if backoff:
                labels.append(
                    f"anchor retry backoff for seqs {backoff}")

        # F2/F6: bounded publishes, state slots reserved for the
        # mint/skipped event when one is still owed.
        reserve = 1 if due or not queue else 0
        budget = min(self.policy.max_publishes_per_tick,
                     max(0, self._state_slots() - reserve))
        if queue and budget == 0 \
                and self._state_slots() <= reserve:
            raise ValueError(
                "cadence state cap leaves no slot to record an "
                "anchor result; refusing to publish unrecorded "
                "(operator rotation required, see state cap "
                "message)")
        results: list[dict] = []
        published_now: list[int] = []
        for seq in queue[:budget]:
            # A1 fencing: ownership revalidated immediately
            # before every publish; a holder that lost the lock
            # (paused, replaced) aborts instead of double-
            # publishing over its successor.
            if not lock.still_owned():
                raise ValueError(
                    "cadence lock lost before anchor publish; "
                    "aborting tick instead of racing the new "
                    "holder")
            attempt = derived.attempts.get(seq, 0) + 1
            # A4: a seq attempted before whose result recording
            # may have been lost is fetch-verified first; a
            # confirmed anchor is recorded without republishing
            # (republish is idempotent by checkpoint hash for
            # providers with no fetch surface, per contract).
            if callable(getattr(self.anchor_provider,
                                "fetch_record", None)) or \
                    callable(getattr(self.anchor_provider,
                                     "fetch", None)):
                if self._verify_claimed(seq, files[seq]) is True:
                    result = {
                        "seq": seq,
                        "checkpoint_hash": files[seq]["hash"],
                        "attempt": attempt,
                        "evidence_verified":
                            self._recognised_provider(),
                        "status": "anchored" if
                        self._recognised_provider() else "published",
                        "detail": "confirmed by provider fetch "
                                  "before republish; prior "
                                  "publish result was not "
                                  "recorded, no second publish"}
                    results.append(result)
                    published_now.append(seq)
                    self._append_run(
                        moment, outcome="anchor_retry",
                        reason="anchor_retry",
                        seq=derived.last_checkpoint_seq,
                        cp_hash=derived.last_checkpoint_hash,
                        stores=commits, growth=growth,
                        elapsed=elapsed,
                        anchor_status=result["status"],
                        anchor_results=[result],
                        reconciled_seq=None,
                        checkpoint_created_at=_iso(
                            derived.last_checkpoint_at)
                        if derived.last_checkpoint_at else None,
                        detail=f"anchor seq {seq} fetch-confirmed "
                               "without republish")
                    derived.attempts[seq] = attempt
                    continue
            result = self._publish(files[seq], attempt)
            results.append(result)
            published_now.append(seq)
            # F5: persist immediately, before any later failure
            # point (due mint, next publish, ...). F7: continue
            # past failures instead of head-of-line blocking.
            self._append_run(
                moment,
                outcome="anchor_retry" if result["status"] in (
                    "anchored", "published")
                else "anchor_retry_failed",
                reason="anchor_retry",
                seq=derived.last_checkpoint_seq,
                cp_hash=derived.last_checkpoint_hash,
                stores=commits, growth=growth, elapsed=elapsed,
                anchor_status=result["status"],
                anchor_results=[result], reconciled_seq=None,
                checkpoint_created_at=_iso(
                    derived.last_checkpoint_at)
                if derived.last_checkpoint_at else None,
                detail=f"anchor attempt {attempt} for seq {seq}: "
                       f"{result['status']}")
            derived.attempts[seq] = attempt
            if result["status"] in ("failed",
                                    "published_unverified",
                                    "submitted-unconfirmed"):
                derived.failures[seq] = \
                    derived.failures.get(seq, 0) + 1
                derived.last_failure_at[seq] = moment
                if derived.failures[seq] \
                        >= self.policy.max_anchor_attempts \
                        and seq not in exhausted:
                    exhausted.append(seq)
        queued = queue[len(published_now):]
        if queued:
            labels.append(
                f"anchor publishes bounded at "
                f"{self.policy.max_publishes_per_tick}/tick; "
                f"seqs {queued} queued for later ticks")
        anchor_failed = any(r["status"] in (
            "failed", "submitted-unconfirmed",
            "published_unverified") for r in results)
        attempts_snapshot = dict(derived.attempts)

        if not due:
            if orphan_seqs or results:
                if orphan_seqs:
                    outcome = "reconciled_anchor_failed" \
                        if anchor_failed else "reconciled"
                    reason = "reconciled"
                else:
                    outcome = "anchor_retry_failed" \
                        if anchor_failed else "anchor_retry"
                    reason = "anchor_retry"
                status = self._anchor_status(results)
                return TickResult(
                    outcome=outcome, reason=reason,
                    checkpoint_seq=derived.last_checkpoint_seq,
                    checkpoint_hash=derived.last_checkpoint_hash,
                    growth=growth, elapsed_seconds=elapsed,
                    anchor_status=status,
                    reconciled_seq=file_seq if orphan_seqs
                    else None,
                    detail="; ".join(labels) or
                    "pending anchor retried; no checkpoint due",
                    queued_anchor_seqs=tuple(queued),
                    state_claimed_anchored_seqs=tuple(
                        state_claimed),
                    exhausted_anchor_seqs=tuple(exhausted),
                    anchor_attempts=attempts_snapshot)
            self._append_run(
                moment, outcome="skipped", reason="none",
                seq=derived.last_checkpoint_seq,
                cp_hash=derived.last_checkpoint_hash,
                stores=commits, growth=growth, elapsed=elapsed,
                anchor_status="not_applicable",
                anchor_results=[], reconciled_seq=None,
                checkpoint_created_at=_iso(
                    derived.last_checkpoint_at)
                if derived.last_checkpoint_at else None,
                detail="; ".join(labels))
            return TickResult(
                outcome="skipped", reason="none",
                checkpoint_seq=derived.last_checkpoint_seq,
                checkpoint_hash=derived.last_checkpoint_hash,
                growth=growth, elapsed_seconds=elapsed,
                detail="not due: growth and elapsed below policy"
                + (("; " + "; ".join(labels)) if labels else ""),
                queued_anchor_seqs=tuple(queued),
                state_claimed_anchored_seqs=tuple(state_claimed),
                exhausted_anchor_seqs=tuple(exhausted),
                anchor_attempts=attempts_snapshot)

        # Due: mint. Retry/adoption results are already durable,
        # so a mint failure cannot lose them (F5).
        if not lock.still_owned():
            raise ValueError(
                "cadence lock lost before checkpoint creation; "
                "aborting tick instead of racing the new holder")
        seq = last_seq + 1
        prev = files.get(last_seq) if last_seq else None
        # A6: retire/rotation passthrough config is idempotent
        # across ticks. Already-applied entries (store already
        # retired vs prev, signer already rotated) are dropped
        # for this mint and labelled, so persistent cron config
        # mints every due tick instead of wedging on tick two.
        effective_retire = []
        for name in self.retire_stores:
            if prev is not None and name not in prev["stores"]:
                labels.append(
                    f"retire_stores {name!r} already retired; "
                    "passthrough idempotent, skipped")
            elif prev is None:
                labels.append(
                    f"retire_stores {name!r} has no prev "
                    "checkpoint yet; passthrough deferred")
            else:
                effective_retire.append(name)
        effective_rotation = self.rotation_prev_keypair
        if effective_rotation is not None:
            prev_signer = prev["signer"] if prev else None
            configured = self._signer["signer_keypair"]
            if prev_signer is None or configured is None or \
                    prev_signer["fingerprint"] \
                    == configured.fingerprint:
                labels.append(
                    "rotation_prev_keypair already applied (no "
                    "signer change vs prev); passthrough "
                    "idempotent, skipped")
                effective_rotation = None
        try:
            checkpoint, _stores = checkpoint_workspace(
                self.root, seq=seq, prev_checkpoint=prev,
                expected_stores=self.expected_stores,
                retire_stores=tuple(effective_retire),
                rotation_prev_keypair=effective_rotation,
                created_at=_iso(moment), **self._signer)
        except ValueError as exc:
            raise ValueError(
                f"cadence checkpoint mint refused: {exc} "
                "(coverage expansion vs the previous checkpoint "
                "is not mintable by design; use retire_stores "
                "for retirement, rotation_prev_keypair for "
                "signer rotation, or start a fresh workspace "
                "chain for a new coverage set)") from exc
        self._write_checkpoint_file(checkpoint)
        heartbeat = time_due and not changed and not growth_due \
            and bool(baseline)
        base_outcome = "heartbeat" if heartbeat else "checkpointed"
        reason = "growth+time" if growth_due and time_due \
            else "growth" if growth_due else "time"
        committed = {
            name: {"length": c["length"],
                   "head_hash": c["head_hash"],
                   "absent": c["absent"]}
            for name, c in checkpoint["stores"].items()}
        # A4: creation is durable in state BEFORE any publish,
        # so an append failure after publish cannot lose the
        # mint into orphan-republish; the seq is pending in
        # state and fetch-verified before any republish.
        self._append_run(
            moment, outcome=base_outcome, reason=reason, seq=seq,
            cp_hash=checkpoint["hash"], stores=committed,
            growth=growth, elapsed=elapsed,
            anchor_status="disabled" if not self.policy.anchor
            else "not_applicable",
            anchor_results=[], reconciled_seq=None,
            checkpoint_created_at=checkpoint["created_at"],
            detail="; ".join(labels + (
                ["anchor pending"] if self.policy.anchor
                else [])))
        mint_result = None
        if self.policy.anchor:
            if len(published_now) < budget:
                if not lock.still_owned():
                    raise ValueError(
                        "cadence lock lost before mint anchor "
                        "publish; checkpoint seq "
                        f"{seq} is durable and pending")
                mint_result = self._publish(
                    checkpoint, derived.attempts.get(seq, 0) + 1)
                results.append(mint_result)
                derived.attempts[seq] = mint_result["attempt"]
                if mint_result["status"] in (
                        "failed", "published_unverified",
                        "submitted-unconfirmed"):
                    anchor_failed = True
                    if mint_result["status"] == \
                            "submitted-unconfirmed":
                        derived.failures[seq] = \
                            derived.failures.get(seq, 0) + 1
                self._append_run(
                    moment,
                    outcome="anchor_retry" if mint_result[
                        "status"] in ("anchored", "published")
                    else "anchor_retry_failed",
                    reason="anchor_retry", seq=seq,
                    cp_hash=checkpoint["hash"], stores=committed,
                    growth=growth, elapsed=elapsed,
                    anchor_status=mint_result["status"],
                    anchor_results=[mint_result],
                    reconciled_seq=None,
                    checkpoint_created_at=checkpoint["created_at"],
                    detail=f"anchor attempt "
                           f"{mint_result['attempt']} for seq "
                           f"{seq}: {mint_result['status']}")
            else:
                queued = queued + [seq]
                labels.append(
                    f"seq {seq} anchor queued (per-tick publish "
                    "bound reached)")
        status = mint_result["status"] if mint_result \
            else ("disabled" if not self.policy.anchor
                  else "not_applicable")
        outcome = base_outcome + "_anchor_failed" \
            if anchor_failed else base_outcome
        signed = checkpoint["signer"] is not None
        detail = ("heartbeat checkpoint (time due, no store "
                  "change)" if heartbeat else "checkpoint minted")
        if not signed:
            detail += "; UNSIGNED checkpoint (no signer configured)"
        if labels:
            detail += "; " + "; ".join(labels)
        return TickResult(
            outcome=outcome, reason=reason, checkpoint_seq=seq,
            checkpoint_hash=checkpoint["hash"], growth=growth,
            elapsed_seconds=elapsed, anchor_status=status,
            reconciled_seq=file_seq if orphan_seqs else None,
            detail=detail,
            queued_anchor_seqs=tuple(queued),
            state_claimed_anchored_seqs=tuple(state_claimed),
            exhausted_anchor_seqs=tuple(exhausted),
            anchor_attempts=dict(derived.attempts))

    def _anchor_status(self, results: list[dict]) -> str:
        if not results:
            return "disabled" if not self.policy.anchor \
                else "not_applicable"
        statuses = {r["status"] for r in results}
        for status in ("failed", "submitted-unconfirmed",
                       "published_unverified", "anchored",
                       "published"):
            if status in statuses:
                return status
        return "not_applicable"

    def _append_run(self, moment, *, outcome, reason, seq, cp_hash,
                    stores, growth, elapsed, anchor_status,
                    anchor_results, reconciled_seq,
                    checkpoint_created_at=None, detail="") -> None:
        # A1 fencing: never append state after losing the lock;
        # the successor's events must not be clobbered (the
        # EventLog rebase is the second line of defence).
        if self._active_lock is not None and not \
                self._active_lock.still_owned():
            raise ValueError(
                "cadence lock lost before state append; "
                "aborting tick instead of clobbering the new "
                "holder's state")
        self._log.append({
            "type": "run", "at": _iso(moment), "outcome": outcome,
            "reason": reason, "checkpoint_seq": seq,
            "checkpoint_hash": cp_hash, "stores": stores,
            "growth": growth, "elapsed_seconds": elapsed,
            "anchor_status": anchor_status,
            "anchor_results": anchor_results,
            "reconciled_seq": reconciled_seq,
            "checkpoint_created_at": checkpoint_created_at,
            "detail": detail[:1000],
        })
