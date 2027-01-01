"""Solana anchoring provider (roadmap phase 4, DEVNET by default).

Phase 3 made checkpoints and proof bundles; what it could not do
is stop an operator from withholding or wholesale-replacing a
checkpoint, because nothing was published anywhere the operator
does not control. This module publishes exactly one value per
checkpoint -- its hash, plus seq and signer fingerprint as
metadata -- as a Solana memo transaction, and can fetch it back.

What goes on-chain, and nothing else:

    {"checkpoint_hash":"<sha256 hex>","format":"super-zyel/anchor v2",
     "genesis_hash":"<base58 genesis hash>","seq":<int>,
     "signer_fingerprint":"<sha256 hex>"|null}

The genesis hash binds the memo to one cluster (audit c1bbc1f
A5): a devnet anchor memo is no longer byte-identical to a
mainnet one. Legacy v1 memos (no genesis binding; the live
devnet seq-1 anchor is one) still parse and fetch, labelled
``legacy-unbound`` in every record, and publish stays idempotent
against them instead of paying for a second anchor.

No store records, no memory, no chain-of-thought, no evidence
bytes. The ledger stays chain-agnostic: this is one
``AnchorProvider`` implementation behind the phase-3 protocol,
and swapping it changes nothing in the cognitive core or trust
engine.

Mechanics (stdlib only, like the rest of the runtime): JSON-RPC
over urllib, hand-built legacy transaction serialization
(shortvec lengths, account keys, recent blockhash, one memo
instruction), signed with the existing pure-Python Ed25519.
The anchoring key is a dedicated keypair whose only job is
paying the memo fee; it is not an identity key and holds no
runtime scopes.

Safety rails:
  * Default endpoint is devnet, but cluster identity NEVER comes
    from the URL (audit A1: substring matching labelled generic
    mainnet endpoints ``custom`` and a userinfo trick
    ``devnet``). Before publish or fetch credit the endpoint
    itself is asked for its genesis hash (``getGenesisHash``)
    and the cluster is identified from that alone. A mainnet
    genesis is REFUSED unless BOTH ``allow_mainnet=True`` and
    the ``SUPER_ZYEL_ALLOW_MAINNET=1`` acknowledgement are
    present. An unrecognised genesis is ``custom-unidentified``:
    publish is refused unless the operator explicitly declares
    the cluster (``declared_cluster=``), and that declaration is
    recorded as ``declared-not-verified`` in every record --
    never silently upgraded to a verified label. This build
    was proven on devnet only; mainnet is not enabled by any
    shipped CLI path.
  * publish() fetches first (paginated through the anchoring
    key's whole visible history, audit A3): a conflicting
    anchor for the same seq is refused, an identical one is
    idempotent (no second transaction, no second fee). A
    bounded search that cannot exhaust history fails explicitly
    as search-incomplete; it never reads as "no anchor exists".
  * publish() reports ``anchored`` only after the transaction
    is observed confirmed (audit A2). Until then the record is
    labelled ``submitted-unconfirmed``. The pending submission
    is persisted BEFORE the transaction is sent, so a new
    provider/process reconciles it before paying a second fee
    (audit 269a036 N2). The safe shape is the default shape
    (audit a3d4844 M2): the pending path is derived
    deterministically -- explicit ``pending_state_path``, else
    ``pending_state_dir``/anchor-pending-<pubkey>.json, else,
    for a keypair loaded from / saved to a key file, the
    canonical per-pubkey state dir (``SUPER_ZYEL_STATE_DIR``,
    else ``$XDG_STATE_HOME/super-zyel``, else
    ``~/.local/state/super-zyel``; created 0700). Pending
    identity is keyed to the anchoring pubkey (genesis checked
    inside the file), NEVER to the key file's location: a
    copied/moved/relative-spelled key file is the same key and
    must share pending state, not silently split it and
    double-pay under a ``persisted`` label (audit ee34709
    S2). Explicit relative pending paths/dirs are absolutized
    at construction so cwd cannot split state either. Publish
    with NO derivable pending path (in-memory key, no explicit
    path/dir) is refused unless the operator explicitly passes
    ``accept_no_reconciliation=True``, labelled
    ``reconciliation: none-accepted-no-reconciliation`` in
    every publish record. A corrupted/tampered pending file
    fails closed before any fee. Publishers sharing one
    anchoring key must share one pending path (the derived
    shapes do); mismatched explicit paths / state dirs /
    filesystems cannot see each other's pending state, though
    a pending file written for a different pubkey/genesis is
    refused where detectable. Pending writes merge with
    on-disk state re-read under a still-valid lock and only
    ever remove entries this critical section wrote (matched
    by tx signature / checkpoint hash); a holder that lost
    its lock does not write pending state at all, so its
    cleanup cannot clobber the current holder's entry
    (audit ee34709 S3). Merge install is compare-and-swap
    (audit 8900ae7 N5): rename the live file aside to a
    claim name, verify the claimed bytes exactly match
    the merge base, install the merged staging file with
    os.link (fails instead of clobbering a file that
    appeared meanwhile), and re-merge on any mismatch, so
    a pause at any install seam cannot erase another
    holder's entry. Claim files left by a crash in that
    window are union-read with the live file and cleaned
    by the next successful merge.
  * Publish check+send is serialised (audit 269a036 N3): an
    in-process lock per anchoring pubkey, plus a cross-process
    lockfile beside the pending state carrying an ownership
    token + heartbeat (audit a3d4844 M3): release is
    rename-and-check (act on the renamed file, verify token,
    restore a successor's lock), heartbeat refreshes the held
    inode via its open fd (never a successor's lock at the
    path), stealing is rename-and-check, and ownership token
    + lock-mtime freshness + the pre-written pending entry
    are re-validated immediately before sendTransaction -- a
    holder that lost its lock aborts before paying. The
    pending entry is persisted BEFORE send, so a stealer that
    acquires the lock during a holder pause sees the
    conflicting submitted-unconfirmed entry for the seq and
    refuses instead of anchoring a conflicting hash
    (audit ee34709 S4). A post-send re-check (lock ownership
    + fetch conflict) surfaces a poisoned seq instead of
    reporting anchored. Irreducible window, stated plainly:
    a process pause longer than ``lock_stale_seconds``
    between the final pre-send validation and the RPC send
    cannot be closed by a file lock alone; it is mitigated
    (pending-conflict refusal by the stealer, post-send
    poison detection, never reporting anchored on detected
    conflict/lock loss), not eliminated -- and none of it
    applies across mismatched pending paths/filesystems or
    after an operator manually clears pending state.
  * Balance is checked before sending; an unfunded anchoring
    key fails with a clear error, never a half-sent claim.
  * Airdrop helper is devnet/testnet only and reports faucet
    rate limits honestly instead of retrying forever.

Fetch/verify trust model: a memo proves nothing by itself --
anyone can memo anything, including a copy of our payload from
their own key. Verification therefore pins the anchoring
pubkey: only memo transactions SIGNED by that key (fee payer /
signer, checked in the transaction's account keys and
signatures) count. RPC responses are untrusted input: shapes
are validated fail-closed, memo parsing is strict (exact
canonical payload, exact field set), wrong-program and
wrong-signer memos are ignored, and conflicting anchors for
one seq fail closed rather than picking a winner.

Honest limits: an anchor proves a hash existed by a slot/time
and was published by the anchoring key; it does not prove the
checkpoint's records are true (H4 unchanged), nor that the
checkpoint is complete. Fetch trusts the RPC endpoint's view
of history unless cross-checked against another endpoint or an
explorer; a lying RPC can hide an anchor (missing -> FAIL,
never a silent PASS) or invent one only if it can also forge
the anchoring key's signature, which the transaction check
below re-verifies locally. Devnet history can reset; a devnet
anchor is a proof of mechanism, not a durable record.
"""
from __future__ import annotations

import base64
import json
import os
import re
import secrets
import threading
import time
from pathlib import Path
import urllib.error
import urllib.request

from .checkpoint import validate_checkpoint_shape
from .gate import strict_json
from .identity import KeyPair, ed25519_verify
from .schema import canonical

ANCHOR_FORMAT = "super-zyel/anchor v2"
LEGACY_ANCHOR_FORMAT = "super-zyel/anchor v1"
MEMO_PROGRAM_ID = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr"
DEVNET_RPC = "https://api.devnet.solana.com"
TESTNET_RPC = "https://api.testnet.solana.com"
MAINNET_RPC = "https://api.mainnet-beta.solana.com"
MAINNET_ENV = "SUPER_ZYEL_ALLOW_MAINNET"
# Cluster identity comes from the endpoint's genesis hash, never
# from its URL (audit A1).
DEVNET_GENESIS_HASH = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG"
TESTNET_GENESIS_HASH = "4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY"
MAINNET_GENESIS_HASH = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"
GENESIS_CLUSTERS = {
    DEVNET_GENESIS_HASH: "devnet",
    TESTNET_GENESIS_HASH: "testnet",
    MAINNET_GENESIS_HASH: "mainnet-beta",
}
KNOWN_CLUSTERS = frozenset(GENESIS_CLUSTERS.values())
# One signature, no priority fee: the base fee is 5000 lamports.
# Require a little headroom so a fee change fails pre-flight
# with a clear message instead of on-chain.
MIN_ANCHOR_BALANCE_LAMPORTS = 10_000
DEFAULT_AIRDROP_LAMPORTS = 1_000_000_000  # 1 devnet SOL
MAX_RPC_RESPONSE_BYTES = 4 * 1024 * 1024
# getSignaturesForAddress page size (RPC cap) and the default
# bound on a full-history anchor search. Hitting the bound with
# history unexhausted is an explicit search-incomplete failure
# (audit A3), never a silent "absent".
MAX_SIGNATURES_PAGE = 1000
MAX_SIGNATURES_SEARCH = MAX_SIGNATURES_PAGE  # legacy alias: page size
DEFAULT_MAX_SEARCH_SIGNATURES = 100_000
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_B58_ALPHABET = ("123456789ABCDEFGHJKLMNPQRSTUVWXYZ"
                 "abcdefghijkmnopqrstuvwxyz")
_B58_INDEX = {c: i for i, c in enumerate(_B58_ALPHABET)}


class SolanaAnchorError(ValueError):
    """Anchoring failure: refused, unfunded, conflicting, or
    malformed/untrusted RPC data. Never a silent success. Every
    malformed-RPC path raises this type (audit A8), never a raw
    ValueError/TypeError from deep in a parser."""


class SolanaAnchorSearchIncomplete(SolanaAnchorError):
    """The bounded anchor search could not exhaust the anchoring
    key's history, so absence/conflict-freedom is unproven.
    Publish and verify must fail on this, never treat it as
    "no anchor exists" (audit A3)."""


PENDING_FORMAT = "super-zyel/anchor-pending v3"
PENDING_FORMAT_V2 = "super-zyel/anchor-pending v2"
PENDING_FORMAT_V1 = "super-zyel/anchor-pending v1"
# Pending-entry sanity bounds (audit a3d4844 LOW): a blockhash
# stays valid ~150 blocks, so a last_valid_block_height far
# beyond current height is tampered state, not a submission
# to wait on forever; entries also carry submitted_at and
# expire. Bounds fail closed before any fee.
MAX_PENDING_ENTRIES = 10_000
MAX_PENDING_HEIGHT_SKEW = 1_000
MAX_PENDING_AGE_SECONDS = 7 * 24 * 3600
MAX_PENDING_CLOCK_SKEW_SECONDS = 3600
# Canonical pending state dir (audit ee34709 S2): pending
# identity is per anchoring pubkey in a location independent
# of where the key file sits. SUPER_ZYEL_STATE_DIR overrides
# (tests/demo point it at scratch so the real home is never
# polluted); a blank override is an operator error, refused
# rather than silently falling back to a different state dir
# than the one intended.
STATE_DIR_ENV = "SUPER_ZYEL_STATE_DIR"


def _canonical_state_dir() -> Path:
    override = os.environ.get(STATE_DIR_ENV)
    if override is not None:
        if not override.strip():
            raise ValueError(
                f"{STATE_DIR_ENV} is set but blank; refusing "
                "to guess a pending state dir")
        return Path(os.path.abspath(override))
    xdg = os.environ.get("XDG_STATE_HOME")
    if xdg and os.path.isabs(xdg):
        return Path(xdg) / "super-zyel"
    return Path.home() / ".local" / "state" / "super-zyel"
# In-process publish serialisation per anchoring pubkey (audit
# 269a036 N3): two providers/threads in one process cannot race
# check+send for the same key. Cross-process serialisation uses
# the pending-state lockfile beside the pending state.
_PUBLISH_LOCKS: dict[str, threading.RLock] = {}
_PUBLISH_LOCKS_GUARD = threading.Lock()


def _publish_lock(pubkey_b58: str) -> threading.RLock:
    with _PUBLISH_LOCKS_GUARD:
        return _PUBLISH_LOCKS.setdefault(
            pubkey_b58, threading.RLock())


# In-process pending-merge serialisation per state path
# (audit 741b33f B9): concurrent writers in one process queue
# on the merge instead of racing union reads against each
# other's rename/link/unlink seams and erroring out with
# their entries lost. RLock so seam re-entry on one thread
# (a paused merge whose stealer merges inside it) still
# exercises the cross-process CAS protocol below.
_PENDING_LOCKS: dict[str, threading.RLock] = {}
_PENDING_LOCKS_GUARD = threading.Lock()


def _pending_lock(path: Path) -> threading.RLock:
    key = os.path.abspath(str(path))
    with _PENDING_LOCKS_GUARD:
        return _PENDING_LOCKS.setdefault(key, threading.RLock())


class _PendingStateChanged(Exception):
    """Internal: live/claim file vanished mid union-read
    because a concurrent merge renamed/unlinked it. The
    read retries; it is never surfaced as corrupt state."""


# ------------------------------------------------------------- base58
def b58encode(data: bytes) -> str:
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("b58encode needs bytes")
    data = bytes(data)
    if not data:
        return ""
    zeros = len(data) - len(data.lstrip(b"\x00"))
    n = int.from_bytes(data, "big")
    out = []
    while n:
        n, rem = divmod(n, 58)
        out.append(_B58_ALPHABET[rem])
    return "1" * zeros + "".join(reversed(out))


def b58decode(text: str) -> bytes:
    if not isinstance(text, str) or not text:
        raise ValueError("base58 text must be a non-empty string")
    if any(c not in _B58_INDEX for c in text):
        raise ValueError("invalid base58 character")
    zeros = len(text) - len(text.lstrip("1"))
    n = 0
    for c in text:
        n = n * 58 + _B58_INDEX[c]
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\x00" * zeros + body


def _pubkey_bytes(value, what="anchoring pubkey") -> bytes:
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    elif isinstance(value, str):
        try:
            raw = b58decode(value)
        except ValueError as exc:
            raise ValueError(f"{what} is not valid base58: {exc}") \
                from None
    else:
        raise ValueError(f"{what} must be base58 str or 32 bytes")
    if len(raw) != 32:
        raise ValueError(f"{what} must decode to 32 bytes")
    return raw


# -------------------------------------------------------- memo payload
def _genesis_hash(value, what="genesis hash") -> str:
    """Validate a base58 32-byte genesis hash; return canonical
    base58 spelling."""
    if not isinstance(value, str) or not value:
        raise SolanaAnchorError(f"{what} must be a base58 string")
    try:
        raw = b58decode(value)
    except ValueError:
        raise SolanaAnchorError(
            f"{what} is not valid base58") from None
    if len(raw) != 32 or b58encode(raw) != value:
        raise SolanaAnchorError(
            f"{what} must be canonical base58 for 32 bytes")
    return value


def anchor_payload(checkpoint: dict, genesis_hash: str) -> dict:
    """The exact v2 dict published on-chain for a checkpoint,
    bound to the cluster's genesis hash (audit A5)."""
    errors = validate_checkpoint_shape(checkpoint)
    if errors:
        raise SolanaAnchorError(f"invalid checkpoint: {errors}")
    signer = checkpoint["signer"]
    return {
        "format": ANCHOR_FORMAT,
        "seq": checkpoint["seq"],
        "checkpoint_hash": checkpoint["hash"],
        "signer_fingerprint": signer["fingerprint"] if signer
        else None,
        "genesis_hash": _genesis_hash(genesis_hash),
    }


def anchor_memo(checkpoint: dict, genesis_hash: str) -> str:
    """Canonical compact v2 memo string for a checkpoint."""
    return canonical(anchor_payload(checkpoint, genesis_hash))


def parse_anchor_memo(text) -> dict | None:
    """Strict memo parse: exact canonical payload or None.

    A memo that is not byte-for-byte the canonical form of a
    well-shaped anchor payload is not an anchor, however close
    it looks. v2 payloads carry the cluster genesis hash; v1
    payloads (legacy, no cluster binding) still parse so the
    existing devnet anchor stays fetchable -- callers label
    them ``legacy-unbound``. Returns the payload dict or None
    (not ours / malformed); never raises on memo content."""
    if not isinstance(text, str) or len(text) > 1024:
        return None
    try:
        payload = strict_json(text.encode("utf-8"))
    except (ValueError, RecursionError):
        return None
    if not isinstance(payload, dict):
        return None
    if payload.get("format") == ANCHOR_FORMAT:
        if set(payload) != {"format", "seq", "checkpoint_hash",
                            "signer_fingerprint", "genesis_hash"}:
            return None
        try:
            _genesis_hash(payload["genesis_hash"])
        except SolanaAnchorError:
            return None
    elif payload.get("format") == LEGACY_ANCHOR_FORMAT:
        if set(payload) != {"format", "seq", "checkpoint_hash",
                            "signer_fingerprint"}:
            return None
    else:
        return None
    if type(payload["seq"]) is not int or payload["seq"] < 1:
        return None
    if not isinstance(payload["checkpoint_hash"], str) \
            or not _HASH_RE.match(payload["checkpoint_hash"]):
        return None
    fp = payload["signer_fingerprint"]
    if fp is not None and not (isinstance(fp, str)
                               and _HASH_RE.match(fp)):
        return None
    if canonical(payload) != text:
        return None
    return payload


# ------------------------------------------------- transaction building
def _shortvec(n: int) -> bytes:
    if type(n) is not int or n < 0 or n > 0xFFFF:
        raise ValueError("shortvec length out of range")
    out = bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def build_memo_message(fee_payer: bytes, recent_blockhash: bytes,
                       memo: str) -> bytes:
    """Serialize a legacy Solana message: one signer (fee payer,
    writable), one readonly program account (memo), one memo
    instruction whose data is the memo bytes and whose sole
    account is the signer (so the memo is attributable)."""
    if len(fee_payer) != 32 or len(recent_blockhash) != 32:
        raise ValueError("fee payer and blockhash must be 32 bytes")
    memo_bytes = memo.encode("utf-8")
    if not memo_bytes or len(memo_bytes) > 566:
        raise ValueError("memo must be 1..566 bytes")
    program = b58decode(MEMO_PROGRAM_ID)
    header = bytes([1, 0, 1])  # 1 sig, 0 readonly signed, 1 ro unsigned
    keys = fee_payer + program
    instruction = (
        bytes([1])                       # program id index
        + _shortvec(1) + bytes([0])      # accounts: [fee payer]
        + _shortvec(len(memo_bytes)) + memo_bytes)
    return (header + _shortvec(2) + keys + recent_blockhash
            + _shortvec(1) + instruction)


def build_signed_memo_transaction(keypair: KeyPair,
                                  recent_blockhash: bytes,
                                  memo: str) -> bytes:
    """Full signed legacy transaction bytes ready for
    sendTransaction (base64 on the wire)."""
    if not isinstance(keypair, KeyPair):
        raise ValueError("keypair must be a KeyPair")
    message = build_memo_message(
        keypair.public_key, recent_blockhash, memo)
    signature = keypair.sign(message)
    return _shortvec(1) + signature + message


# ------------------------------------------------------------ RPC layer
def _default_transport(url: str, payload: dict, timeout: float) -> dict:
    body = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            raw = resp.read(MAX_RPC_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        # Some RPC errors arrive as HTTP errors with a JSON-RPC
        # body (e.g. devnet faucet closed: HTTP 410 + message
        # pointing at faucet.solana.com). Surface that message
        # honestly instead of a bare status code.
        detail = ""
        try:
            body = strict_json(
                exc.read(MAX_RPC_RESPONSE_BYTES + 1))
            if isinstance(body, dict) and isinstance(
                    body.get("error"), dict):
                detail = str(body["error"].get("message") or "")
        except Exception:
            detail = ""
        raise SolanaAnchorError(
            f"RPC request to {url} failed: HTTP {exc.code}"
            + (f": {detail}" if detail else "")) from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise SolanaAnchorError(
            f"RPC request to {url} failed: {exc}") from None
    if len(raw) > MAX_RPC_RESPONSE_BYTES:
        raise SolanaAnchorError("RPC response exceeds size cap")
    try:
        parsed = strict_json(raw)
    except (ValueError, RecursionError):
        raise SolanaAnchorError(
            "RPC response is not strict JSON") from None
    if not isinstance(parsed, dict):
        raise SolanaAnchorError("RPC response is not a JSON object")
    return parsed


class SolanaAnchorProvider:
    """AnchorProvider over Solana memo transactions.

    ``keypair`` is required to publish; fetch-only verification
    needs just ``anchoring_pubkey`` (the pin). When both are
    given they must agree. ``transport`` is injectable for
    tests: callable(url, payload_dict) -> response_dict; the
    default is urllib JSON-RPC. No network happens at
    construction, so cluster identity is unknown until
    ``identify_cluster()`` asks the endpoint for its genesis
    hash -- the URL never labels the cluster (audit A1).
    ``declared_cluster`` is the operator's explicit declaration
    for an endpoint whose genesis hash is unrecognised; it is
    recorded as declared-not-verified, and a declaration that
    contradicts a recognised genesis hash is refused."""

    # verify_bundle (audit A4): this provider is external
    # publication, and says so in a machine-readable way.
    anchor_kind = "solana-onchain"
    external_publication = True

    def __init__(self, keypair: KeyPair | None = None, *,
                 anchoring_pubkey=None,
                 rpc_url: str = DEVNET_RPC,
                 allow_mainnet: bool = False,
                 declared_cluster: str | None = None,
                 max_search_signatures: int =
                 DEFAULT_MAX_SEARCH_SIGNATURES,
                 confirm_attempts: int = 30,
                 confirm_delay_seconds: float = 2.0,
                 pending_state_path=None,
                 pending_state_dir=None,
                 accept_no_reconciliation: bool = False,
                 lock_timeout_seconds: float = 180.0,
                 lock_stale_seconds: float = 600.0,
                 sleep=time.sleep,
                 transport=None, timeout: float = 30.0):
        if not isinstance(rpc_url, str) or not rpc_url.startswith(
                ("https://", "http://")):
            raise ValueError("rpc_url must be an http(s) URL")
        if type(allow_mainnet) is not bool:
            raise ValueError("allow_mainnet must be a bool")
        if declared_cluster is not None and \
                declared_cluster not in KNOWN_CLUSTERS:
            raise ValueError(
                "declared_cluster must be one of "
                f"{sorted(KNOWN_CLUSTERS)} or None")
        if type(max_search_signatures) is not int \
                or max_search_signatures < 1:
            raise ValueError("max_search_signatures must be a "
                             "positive int")
        if type(confirm_attempts) is not int \
                or confirm_attempts < 1:
            raise ValueError("confirm_attempts must be a "
                             "positive int")
        if type(confirm_delay_seconds) not in (int, float) \
                or isinstance(confirm_delay_seconds, bool) \
                or confirm_delay_seconds < 0:
            raise ValueError("confirm_delay_seconds must be >= 0")
        for _name, _value in (
                ("lock_timeout_seconds", lock_timeout_seconds),
                ("lock_stale_seconds", lock_stale_seconds)):
            if type(_value) not in (int, float) \
                    or isinstance(_value, bool) or _value < 0:
                raise ValueError(f"{_name} must be >= 0")
        self._lock_timeout_seconds = float(lock_timeout_seconds)
        self._lock_stale_seconds = float(lock_stale_seconds)
        if type(accept_no_reconciliation) is not bool:
            raise ValueError(
                "accept_no_reconciliation must be a bool")
        self._accept_no_reconciliation = accept_no_reconciliation
        # S2: absolutize explicit pending paths at
        # construction (abspath, no symlink resolution, so
        # the symlink guards still see the spelled path) --
        # a relative spelling must not split pending state
        # across cwds.
        self._pending_state_dir = (
            Path(os.path.abspath(pending_state_dir))
            if pending_state_dir is not None else None)
        self._pending_state_path = (
            Path(os.path.abspath(pending_state_path))
            if pending_state_path is not None else None)
        # Lock handle of the publish critical section this
        # instance is currently inside, if any (S3/S4 pending
        # writes and pre-send validation consult it).
        self._active_lock_handle = None
        self._pending_derivation = (
            "explicit-path" if pending_state_path is not None
            else None)
        self.rpc_url = rpc_url
        self.allow_mainnet = allow_mainnet
        self.declared_cluster = declared_cluster
        self._max_search_signatures = max_search_signatures
        self._confirm_attempts = confirm_attempts
        self._confirm_delay_seconds = confirm_delay_seconds
        self._sleep = sleep
        self._genesis_hash: str | None = None
        self._identified_cluster: str | None = None
        self._cluster_source: str | None = None
        # seq -> submitted-but-unconfirmed record, so a republish
        # reconciles before paying again (audits A2, 269a036
        # N2). Persisted to pending_state_path when configured,
        # so reconciliation survives the process boundary.
        self._pending: dict[int, dict] = {}
        if keypair is not None and not isinstance(keypair, KeyPair):
            raise ValueError("keypair must be a KeyPair")
        self.keypair = keypair
        pinned = None
        if anchoring_pubkey is not None:
            pinned = _pubkey_bytes(anchoring_pubkey)
        if keypair is not None:
            if pinned is not None and pinned != keypair.public_key:
                raise ValueError(
                    "anchoring_pubkey does not match keypair")
            pinned = keypair.public_key
        if pinned is None:
            raise ValueError(
                "anchoring pubkey required: pass keypair (publish) "
                "or anchoring_pubkey (fetch/verify pin). Anyone "
                "can memo anything; an unpinned fetch proves "
                "nothing.")
        self._pubkey = pinned
        # M2/S2: derive the pending path deterministically so
        # every publisher for this key reconciles against the
        # same state by default. Explicit path wins, then an
        # explicit state dir (file named by pubkey), then --
        # for a keypair that came from a key file -- the
        # canonical per-pubkey state dir. The key file's
        # LOCATION is deliberately not used: a copied, moved,
        # hardlinked, or relative-spelled key file is the same
        # key and must share one pending file (and its lock),
        # never split state and double-pay labelled
        # "persisted". Genesis is not known at construction
        # (no network here), so the filename keys on pubkey
        # and the genesis inside the file is validated on
        # every load/merge.
        if self._pending_state_path is None \
                and self._pending_state_dir is not None:
            self._pending_state_path = \
                self._pending_state_dir / (
                    "anchor-pending-"
                    f"{self.anchoring_pubkey_b58}.json")
            self._pending_derivation = "state-dir"
        if self._pending_state_path is None and keypair is not None:
            source = getattr(keypair, "source_path", None)
            if source is not None:
                self._pending_state_dir = _canonical_state_dir()
                self._pending_state_path = \
                    self._pending_state_dir / (
                        "anchor-pending-"
                        f"{self.anchoring_pubkey_b58}.json")
                self._pending_derivation = "canonical-state-dir"
        self._transport = transport or (
            lambda url, payload: _default_transport(
                url, payload, timeout))
        self._rpc_id = 0

    @property
    def anchoring_pubkey(self) -> bytes:
        return self._pubkey

    @property
    def anchoring_pubkey_b58(self) -> str:
        return b58encode(self._pubkey)

    @property
    def cluster(self) -> str:
        """Identified cluster, else the operator declaration,
        else ``unidentified``. Never derived from the URL."""
        return self._identified_cluster \
            or self.declared_cluster or "unidentified"

    @property
    def genesis_hash(self) -> str | None:
        return self._genesis_hash

    @property
    def cluster_source(self) -> str | None:
        """``genesis-hash`` (endpoint-identified),
        ``declared-not-verified`` (operator declaration for an
        unrecognised genesis), or None before identification."""
        return self._cluster_source

    def explorer_url(self, tx_signature: str) -> str:
        cluster = self.cluster
        suffix = "" if cluster in ("mainnet-beta", "unidentified",
                                   "custom-unidentified") \
            else f"?cluster={cluster}"
        return (f"https://explorer.solana.com/tx/{tx_signature}"
                f"{suffix}")

    def identify_cluster(self, *, refresh: bool = False) -> str:
        """Ask the endpoint for its genesis hash and identify
        the cluster from that alone (audit A1). Cached, but
        publish/fetch re-ask (``refresh=True``) so an endpoint
        cannot present one cluster at identification and serve
        another cluster's history afterwards; a changed genesis
        is refused. Mainnet genesis requires the double
        acknowledgement whatever the URL looks like; an
        unrecognised genesis is ``custom-unidentified`` unless
        the operator declared a cluster, recorded
        declared-not-verified. A declaration contradicting a
        recognised genesis is refused."""
        if self._identified_cluster is not None and not refresh:
            return self._identified_cluster
        result = self._rpc("getGenesisHash", [])
        genesis = _genesis_hash(result, "RPC getGenesisHash result")
        if self._genesis_hash is not None \
                and genesis != self._genesis_hash:
            raise SolanaAnchorError(
                "endpoint genesis hash changed mid-session "
                f"({self._genesis_hash} -> {genesis}); refusing "
                "to credit anchors across a cluster switch")
        known = GENESIS_CLUSTERS.get(genesis)
        if known is not None:
            if self.declared_cluster is not None \
                    and self.declared_cluster != known:
                raise SolanaAnchorError(
                    f"declared cluster {self.declared_cluster!r} "
                    f"contradicts endpoint genesis hash "
                    f"{genesis} ({known}); refusing to mislabel "
                    "the cluster")
            cluster, source = known, "genesis-hash"
        elif self.declared_cluster is not None:
            cluster = self.declared_cluster
            source = "declared-not-verified"
        else:
            cluster, source = "custom-unidentified", "genesis-hash"
        if cluster == "mainnet-beta":
            if not self.allow_mainnet:
                raise SolanaAnchorError(
                    "mainnet-beta endpoint refused (identified by "
                    f"genesis hash {genesis}, not by URL): "
                    "anchoring is devnet-only unless "
                    "allow_mainnet=True AND "
                    f"{MAINNET_ENV}=1 are both set explicitly")
            if os.environ.get(MAINNET_ENV) != "1":
                raise SolanaAnchorError(
                    "mainnet-beta endpoint refused (identified by "
                    f"genesis hash {genesis}, not by URL): "
                    f"{MAINNET_ENV}=1 acknowledgement is required "
                    "in addition to allow_mainnet=True")
        self._genesis_hash = genesis
        self._identified_cluster = cluster
        self._cluster_source = source
        return cluster

    def _require_publishable_cluster(self) -> str:
        cluster = self.identify_cluster(refresh=True)
        if cluster == "custom-unidentified":
            raise SolanaAnchorError(
                "publish refused: endpoint genesis hash "
                f"{self._genesis_hash} is not a recognised "
                "cluster and no declared_cluster was supplied; "
                "an unidentified cluster must not publish under "
                "a devnet claim. Declare the cluster explicitly "
                "(recorded declared-not-verified) if this is a "
                "custom endpoint you operate.")
        return cluster

    # -- RPC plumbing: every response shape-validated, fail closed
    def _rpc(self, method: str, params: list):
        self._rpc_id += 1
        payload = {"jsonrpc": "2.0", "id": self._rpc_id,
                   "method": method, "params": params}
        try:
            response = self._transport(self.rpc_url, payload)
        except SolanaAnchorError:
            raise
        except Exception as exc:  # audit A8: uniform error type
            raise SolanaAnchorError(
                f"RPC {method}: transport failed: "
                f"{type(exc).__name__}: {exc}") from None
        if not isinstance(response, dict):
            raise SolanaAnchorError(
                f"RPC {method}: response is not an object")
        if response.get("jsonrpc") != "2.0" \
                or type(response.get("id")) is not int \
                or response.get("id") != self._rpc_id:
            raise SolanaAnchorError(
                f"RPC {method}: jsonrpc/id mismatch (untrusted "
                "or crossed response refused)")
        if "error" in response and response["error"] is not None:
            error = response["error"]
            message = error.get("message") if isinstance(
                error, dict) else None
            raise SolanaAnchorError(
                f"RPC {method} error: {message or error!r}")
        if "result" not in response:
            raise SolanaAnchorError(
                f"RPC {method}: response has no result")
        return response["result"]

    def balance_lamports(self) -> int:
        self.identify_cluster(refresh=True)
        result = self._rpc("getBalance", [
            self.anchoring_pubkey_b58, {"commitment": "confirmed"}])
        value = result.get("value") if isinstance(result, dict) \
            else None
        if type(value) is not int or value < 0:
            raise SolanaAnchorError(
                "RPC getBalance: malformed value")
        return value

    def request_airdrop(
            self, lamports: int = DEFAULT_AIRDROP_LAMPORTS) -> str:
        """Devnet/testnet faucet. Returns the airdrop tx
        signature. Rate limits surface as SolanaAnchorError
        with the faucet's own message -- never retried silently
        and never faked. Note: the public devnet RPC faucet is
        closed (HTTP 410, verified 2026-12-31); devnet SOL then
        comes from https://faucet.solana.com or another funded
        devnet wallet, and this helper reports that honestly."""
        cluster = self.identify_cluster(refresh=True)
        if cluster not in ("devnet", "testnet"):
            raise SolanaAnchorError(
                f"airdrop refused on cluster {cluster!r} "
                f"({self._cluster_source}): faucets exist on "
                "devnet/testnet only")
        if type(lamports) is not int or lamports <= 0 \
                or lamports > 2_000_000_000:
            raise ValueError("airdrop lamports out of range")
        result = self._rpc("requestAirdrop", [
            self.anchoring_pubkey_b58, lamports,
            {"commitment": "confirmed"}])
        if not isinstance(result, str) or not result:
            raise SolanaAnchorError(
                "RPC requestAirdrop: malformed signature")
        try:
            if len(b58decode(result)) != 64:
                raise ValueError
        except ValueError:
            raise SolanaAnchorError(
                "RPC requestAirdrop: signature is not 64-byte "
                "base58") from None
        return result

    def wait_for_balance(self, minimum: int, *,
                         attempts: int = 30,
                         delay_seconds: float = 2.0,
                         sleep=time.sleep) -> int:
        """Poll until the anchoring key holds ``minimum``
        lamports (airdrop confirmation). Bounded; raises with
        the last seen balance instead of waiting forever."""
        last = 0
        for attempt in range(attempts):
            last = self.balance_lamports()
            if last >= minimum:
                return last
            if attempt + 1 < attempts:
                sleep(delay_seconds)
        raise SolanaAnchorError(
            f"anchoring key balance {last} lamports still below "
            f"{minimum} after {attempts} checks on "
            f"{self.cluster} (airdrop unconfirmed or faucet "
            "rate-limited)")

    def _recent_blockhash(self) -> tuple[bytes, int]:
        """(blockhash, lastValidBlockHeight) -- the height past
        which a transaction using this blockhash can no longer
        land, needed for confirmation/expiry (audit A2)."""
        result = self._rpc("getLatestBlockhash",
                           [{"commitment": "confirmed"}])
        value = result.get("value") if isinstance(result, dict) \
            else None
        blockhash = value.get("blockhash") if isinstance(
            value, dict) else None
        last_valid = value.get("lastValidBlockHeight") \
            if isinstance(value, dict) else None
        if not isinstance(blockhash, str) \
                or type(last_valid) is not int or last_valid < 0:
            raise SolanaAnchorError(
                "RPC getLatestBlockhash: malformed result")
        try:
            raw = b58decode(blockhash)
        except ValueError:
            raise SolanaAnchorError(
                "RPC getLatestBlockhash: blockhash is not "
                "base58") from None
        if len(raw) != 32:
            raise SolanaAnchorError(
                "RPC getLatestBlockhash: blockhash is not "
                "32 bytes")
        return raw, last_valid

    def _signature_status(self, signature: str) -> dict | None:
        """One getSignatureStatuses probe, shape-validated.
        Returns the status dict or None when the RPC has never
        seen the signature."""
        result = self._rpc("getSignatureStatuses", [
            [signature], {"searchTransactionHistory": True}])
        value = result.get("value") if isinstance(result, dict) \
            else None
        if not isinstance(value, list) or len(value) != 1:
            raise SolanaAnchorError(
                "RPC getSignatureStatuses: malformed value")
        status = value[0]
        if status is None:
            return None
        if not isinstance(status, dict):
            raise SolanaAnchorError(
                "RPC getSignatureStatuses: malformed status")
        confirmation = status.get("confirmationStatus")
        if confirmation is not None and confirmation not in (
                "processed", "confirmed", "finalized"):
            raise SolanaAnchorError(
                "RPC getSignatureStatuses: unknown "
                "confirmationStatus")
        slot = status.get("slot")
        if slot is not None and type(slot) is not int:
            raise SolanaAnchorError(
                "RPC getSignatureStatuses: malformed slot")
        return status

    def _block_height(self) -> int:
        result = self._rpc("getBlockHeight",
                           [{"commitment": "confirmed"}])
        if type(result) is not int or result < 0:
            raise SolanaAnchorError(
                "RPC getBlockHeight: malformed result")
        return result

    def _confirm(self, record: dict) -> dict:
        """Poll until the submitted anchor tx is confirmed or
        its blockhash validity expires (audit A2). Mutates and
        returns ``record`` with status ``anchored`` (slot set)
        or ``submitted-unconfirmed``; a failed tx raises."""
        signature = record["tx_signature"]
        last_valid = record["last_valid_block_height"]
        for attempt in range(self._confirm_attempts):
            status = self._signature_status(signature)
            if status is not None:
                if status.get("err") is not None:
                    self._clear_pending(
                        record["seq"],
                        tx_signature=record["tx_signature"])
                    raise SolanaAnchorError(
                        f"anchor transaction {signature} failed "
                        f"on {self.cluster}: {status['err']!r}; "
                        "nothing was anchored")
                if status.get("confirmationStatus") in (
                        "confirmed", "finalized"):
                    record["status"] = "anchored"
                    record["slot"] = status.get("slot")
                    record["confirmation_status"] = \
                        status["confirmationStatus"]
                    # S3: merge-clear only our own entry; on
                    # lock loss nothing is written and the
                    # entry stays for reconciliation.
                    self._clear_pending(
                        record["seq"],
                        tx_signature=record["tx_signature"])
                    return record
            # Not confirmed (yet): expired blockhash validity
            # with no confirmation means it can no longer land
            # as submitted -- label it, never claim anchored.
            if self._block_height() > last_valid:
                record["status"] = "submitted-unconfirmed"
                record["confirmation_status"] = \
                    status.get("confirmationStatus") \
                    if status else None
                return record
            if attempt + 1 < self._confirm_attempts:
                self._sleep(self._confirm_delay_seconds)
        record["status"] = "submitted-unconfirmed"
        return record

    # -- pending submission persistence + publish lock (N2/N3)
    @property
    def pending_state_path(self):
        return self._pending_state_path

    @property
    def pending_derivation(self):
        """How the pending path was chosen: explicit-path,
        state-dir, canonical-state-dir, or None (no
        reconciliation)."""
        return self._pending_derivation

    @property
    def reconciliation_label(self) -> str:
        if self._pending_state_path is not None:
            return "persisted"
        if self._accept_no_reconciliation:
            return "none-accepted-no-reconciliation"
        # No record is emitted in this shape (publish is
        # refused); the label must not claim an acceptance
        # that never happened.
        return "none-not-accepted-publish-refused"

    def _require_reconciliation_shape(self) -> None:
        """M2: publish without persisted pending state is the
        double-pay shape; refuse it unless the operator
        explicitly accepted it (labelled in every record)."""
        if self._pending_state_path is None \
                and not self._accept_no_reconciliation:
            raise SolanaAnchorError(
                "publish refused: no pending-state path could "
                "be derived (pass pending_state_path, "
                "pending_state_dir, or a keypair loaded from a "
                "key file for canonical per-pubkey state), so "
                "a submitted-but-unconfirmed anchor could not "
                "be reconciled by a new process and a "
                "republish could pay a second fee. Pass "
                "accept_no_reconciliation=True only if that "
                "risk is explicitly accepted; it is labelled "
                "in every publish record.")
        if self._pending_state_dir is not None and \
                self._pending_derivation in (
                    "state-dir", "canonical-state-dir"):
            # Create the state dir on first publish (0700),
            # refusing symlinks; the pending guard then checks
            # the parent again before every write. An explicit
            # pending path wins over a state dir, so an unused
            # (even symlinked) dir must not refuse publish.
            parent = self._pending_state_dir
            if parent.is_symlink():
                raise SolanaAnchorError(
                    "refusing pending state dir through a "
                    "symlink")
            if not parent.exists():
                parent.mkdir(parents=True, mode=0o700)
                # mkdir mode honours umask; force 0700 on the
                # leaf we just created.
                os.chmod(parent, 0o700)
            if not parent.is_dir():
                raise SolanaAnchorError(
                    "pending state dir is not a directory")

    def _pending_guard_path(self) -> Path:
        path = self._pending_state_path
        parent = path.parent
        if parent.is_symlink() or not parent.is_dir():
            raise SolanaAnchorError(
                "pending anchor state parent must be a real "
                "directory (symlink/missing refused)")
        if path.is_symlink():
            raise SolanaAnchorError(
                "refusing pending anchor state through a symlink")
        return path

    @staticmethod
    def _pending_claim_prefix(path: Path) -> str:
        return f".{path.name}.claim-"

    @staticmethod
    def _pending_entries_same(a: dict, b: dict) -> bool:
        """Same pending entry, ignoring a submitted_at that
        only one side carries (legacy v1 entries gain one on
        merge-normalisation; that alone is not a conflict).
        Two different submitted_at values for an otherwise
        identical entry are the same submission re-stamped:
        union keeps the earlier (age bounds stay fail-
        closed). Any other field difference is a conflict."""
        strip = lambda e: {k: v for k, v in e.items()
                           if k != "submitted_at"}
        return strip(a) == strip(b)

    def _union_pending_entries(self, into: dict,
                               extra: dict) -> dict:
        for seq, entry in extra.items():
            current = into.get(seq)
            if current is None:
                into[seq] = dict(entry)
            elif not self._pending_entries_same(current, entry):
                raise SolanaAnchorError(
                    f"conflicting pending entries for seq {seq} "
                    "across pending state files; refusing to "
                    "publish over either -- reconcile manually")
            elif "submitted_at" in entry and (
                    "submitted_at" not in current
                    or entry["submitted_at"]
                    < current["submitted_at"]):
                into[seq] = dict(entry)
        return into

    def _read_pending_state(self):
        """(raw_or_None, {seq: entry}, [claim_paths], removed).

        Entries are the UNION of the live pending file and
        any merge-claim files beside it (audit 8900ae7 N5):
        a merge renames the live file aside to a claim name
        before installing its merged successor, so a crash
        or pause in that window leaves entries only in the
        claim file. Union-reading claims means those entries
        are never treated as "nothing pending" (no double
        fee) and the next merge incorporates and cleans
        them. A symlinked/corrupt/conflicting claim refuses
        fail-closed, exactly like a corrupt live file.
        Claim entries matching a removed tombstone are
        suppressed, never resurrected (B8); live entries are
        authoritative over tombstones. Files vanishing
        mid-read under a concurrent merge retry the whole
        read instead of erroring (B9)."""
        for attempt in range(100):
            try:
                return self._read_pending_state_once()
            except _PendingStateChanged:
                if attempt == 99:
                    raise SolanaAnchorError(
                        "pending anchor state kept changing "
                        "under concurrent merges; refusing to "
                        "publish over it") from None
                time.sleep(0.001 * min(attempt + 1, 10))
        raise AssertionError("unreachable")

    def _read_pending_state_once(self):
        path = self._pending_guard_path()
        raw = None
        entries: dict[int, dict] = {}
        removed: list[dict] = []
        if path.exists():
            try:
                raw = path.read_bytes()
            except FileNotFoundError:
                raise _PendingStateChanged from None
            except OSError as exc:
                raise SolanaAnchorError(
                    f"pending anchor state unreadable: {exc}") \
                    from None
            entries, removed = self._parse_pending_raw(raw)
        claims = []
        prefix = self._pending_claim_prefix(path)
        try:
            children = sorted(path.parent.iterdir())
        except OSError as exc:
            raise SolanaAnchorError(
                f"pending anchor state dir unreadable: {exc}") \
                from None
        claim_entries = []
        for child in children:
            if not child.name.startswith(prefix):
                continue
            if child.is_symlink():
                raise SolanaAnchorError(
                    "refusing pending merge-claim that is not "
                    f"a regular file: {child.name}")
            if not child.is_file():
                if not child.exists():
                    # Incorporated and unlinked by a
                    # concurrent merge after iterdir (B9).
                    raise _PendingStateChanged from None
                raise SolanaAnchorError(
                    "refusing pending merge-claim that is not "
                    f"a regular file: {child.name}")
            try:
                claim_raw = child.read_bytes()
            except FileNotFoundError:
                raise _PendingStateChanged from None
            except OSError as exc:
                raise SolanaAnchorError(
                    "pending merge-claim unreadable: "
                    f"{exc}") from None
            parsed_entries, parsed_removed = \
                self._parse_pending_raw(claim_raw)
            claim_entries.append(parsed_entries)
            for tombstone in parsed_removed:
                if tombstone not in removed:
                    removed.append(tombstone)
            claims.append(child)
        for parsed in claim_entries:
            for seq, entry in parsed.items():
                if any(self._tombstone_matches(t, entry)
                       for t in removed):
                    # Cleared entry surviving only in a stale
                    # claim: tombstone suppresses it (B8).
                    # A live copy of the same entry stays --
                    # live state is authoritative.
                    continue
                self._union_pending_entries(
                    entries, {seq: entry})
        if len(entries) > MAX_PENDING_ENTRIES:
            raise SolanaAnchorError(
                "pending anchor state exceeds entry cap")
        return raw, entries, claims, removed

    def _read_pending_entries(self):
        """(raw_bytes_or_None, {seq: entry}) from disk, shape-
        validated fail-closed. Corrupted/mismatched state is
        never treated as "nothing pending" (audit 269a036
        N2). Age/height tamper bounds live in _load_pending;
        merge-writes re-read through here so they preserve
        entries another holder persisted meanwhile (S3).
        Entries union live file + merge-claim leftovers
        (N5); see _read_pending_state."""
        raw, entries, _claims, _removed = \
            self._read_pending_state()
        return raw, entries

    def _parse_pending_raw(self, raw: bytes):
        """({seq: entry}, [removed tombstones]).

        v3 adds ``removed``: tombstones for entries a merge
        cleared, so a stale merge-claim still carrying the
        cleared entry cannot resurrect it through the union
        read (audit 741b33f B8). v1/v2 carry none."""
        if len(raw) > 1024 * 1024:
            raise SolanaAnchorError(
                "pending anchor state exceeds size cap")
        try:
            state = strict_json(raw)
        except (ValueError, RecursionError):
            raise SolanaAnchorError(
                "pending anchor state is not strict JSON; "
                "refusing to publish over unparseable pending "
                "state") from None
        expected_keys = {"format", "anchoring_pubkey", "entries"}
        if isinstance(state, dict) \
                and state.get("format") == PENDING_FORMAT:
            expected_keys.add("removed")
        if not isinstance(state, dict) \
                or set(state) != expected_keys \
                or state.get("format") not in (
                    PENDING_FORMAT, PENDING_FORMAT_V2,
                    PENDING_FORMAT_V1) \
                or state.get("anchoring_pubkey") \
                != self.anchoring_pubkey_b58 \
                or not isinstance(state.get("entries"), dict) \
                or len(state["entries"]) > MAX_PENDING_ENTRIES:
            raise SolanaAnchorError(
                "pending anchor state shape/pubkey mismatch; "
                "refusing to publish over it")
        legacy = state["format"] == PENDING_FORMAT_V1
        removed = []
        if state["format"] == PENDING_FORMAT:
            raw_removed = state["removed"]
            if not isinstance(raw_removed, list) \
                    or len(raw_removed) > MAX_PENDING_ENTRIES:
                raise SolanaAnchorError(
                    "pending anchor state removed list "
                    "malformed; refusing to publish over it")
            for tombstone in raw_removed:
                ok = isinstance(tombstone, dict) and set(
                    tombstone) == {"seq", "tx_signature",
                                   "checkpoint_hash"} \
                    and type(tombstone["seq"]) is int \
                    and tombstone["seq"] >= 1
                if ok and tombstone["tx_signature"] is not None:
                    try:
                        sig_raw = b58decode(
                            tombstone["tx_signature"])
                        ok = len(sig_raw) == 64 \
                            and b58encode(sig_raw) \
                            == tombstone["tx_signature"]
                    except Exception:
                        ok = False
                if ok and tombstone["checkpoint_hash"] \
                        is not None:
                    ok = isinstance(
                        tombstone["checkpoint_hash"], str) \
                        and bool(_HASH_RE.match(
                            tombstone["checkpoint_hash"]))
                if ok and tombstone["tx_signature"] is None \
                        and tombstone["checkpoint_hash"] is None:
                    ok = False
                if not ok:
                    raise SolanaAnchorError(
                        "pending anchor state tombstone "
                        "malformed; refusing to publish over it")
                removed.append(dict(tombstone))
        entries = {}
        for seq_text, entry in state["entries"].items():
            expected_keys = {
                "seq", "checkpoint_hash", "signer_fingerprint",
                "tx_signature", "last_valid_block_height",
                "cluster", "genesis_hash", "anchoring_pubkey"}
            if not legacy:
                expected_keys.add("submitted_at")
            ok = isinstance(entry, dict) \
                and set(entry) == expected_keys
            if ok:
                ok = type(entry["seq"]) is int \
                    and entry["seq"] >= 1 \
                    and str(entry["seq"]) == seq_text \
                    and isinstance(entry["checkpoint_hash"], str) \
                    and bool(_HASH_RE.match(
                        entry["checkpoint_hash"])) \
                    and (entry["signer_fingerprint"] is None
                         or (isinstance(
                             entry["signer_fingerprint"], str)
                             and bool(_HASH_RE.match(
                                 entry["signer_fingerprint"])))) \
                    and type(entry["last_valid_block_height"]) \
                    is int \
                    and entry["last_valid_block_height"] >= 0 \
                    and entry["anchoring_pubkey"] \
                    == self.anchoring_pubkey_b58
                try:
                    sig_raw = b58decode(entry["tx_signature"])
                    # Canonical spelling only: a re-spelled
                    # signature is tampered state.
                    ok = ok and len(sig_raw) == 64 \
                        and b58encode(sig_raw) \
                        == entry["tx_signature"]
                    _genesis_hash(entry["genesis_hash"])
                    # Cluster label must agree with its genesis
                    # where the genesis is known; a mismatched
                    # pair is tampered identity (M2).
                    known = GENESIS_CLUSTERS.get(
                        entry["genesis_hash"])
                    if known is not None:
                        ok = ok and entry["cluster"] == known
                    if not legacy:
                        submitted = entry["submitted_at"]
                        ok = ok and type(submitted) in (
                            int, float) \
                            and not isinstance(submitted, bool) \
                            and submitted > 0
                except Exception:
                    ok = False
            if not ok:
                raise SolanaAnchorError(
                    "pending anchor state entry malformed; "
                    "refusing to publish over it")
            if self._genesis_hash is not None and \
                    entry["genesis_hash"] != self._genesis_hash:
                raise SolanaAnchorError(
                    "pending anchor state is for a different "
                    "cluster genesis; refusing to publish over "
                    "it")
            entries[entry["seq"]] = dict(entry)
        return entries, removed

    @staticmethod
    def _tombstone_matches(tombstone: dict, entry: dict) -> bool:
        return tombstone["seq"] == entry["seq"] and all(
            tombstone[key] is None
            or tombstone[key] == entry.get(key)
            for key in ("tx_signature", "checkpoint_hash"))

    def _pending_entry_to_record(self, entry: dict) -> dict:
        return {
            **entry, "slot": None, "block_time": None,
            "cluster_source": self._cluster_source,
            "anchor_format": ANCHOR_FORMAT,
            "cluster_binding": "genesis-bound",
            "status": "submitted-unconfirmed",
            "confirmation_status": None,
            "already_anchored": False}

    def _pending_record_to_entry(self, seq: int,
                                 record: dict) -> dict:
        return {
            "seq": seq,
            "checkpoint_hash": record["checkpoint_hash"],
            "signer_fingerprint":
                record["signer_fingerprint"],
            "tx_signature": record["tx_signature"],
            "last_valid_block_height":
                record["last_valid_block_height"],
            "submitted_at": record.get(
                "submitted_at", time.time()),
            "cluster": record["cluster"],
            "genesis_hash": record["genesis_hash"],
            "anchoring_pubkey": self.anchoring_pubkey_b58}

    def _load_pending(self) -> None:
        """Load persisted pending submissions into memory.
        Disk is authoritative when a pending path is
        configured (S3): stale in-memory entries absent on
        disk must not resurrect. Tamper bounds fail closed
        BEFORE any fee."""
        if self._pending_state_path is None:
            return
        _raw, entries = self._read_pending_entries()
        for entry in entries.values():
            # LOW bounds: tampered far-future validity or
            # submitted_at must not park publish in
            # submitted-unconfirmed forever.
            if "submitted_at" in entry:
                age = time.time() - entry["submitted_at"]
                if age < -MAX_PENDING_CLOCK_SKEW_SECONDS:
                    raise SolanaAnchorError(
                        "pending anchor state entry submitted_at "
                        "is implausibly in the future; refusing "
                        "to publish over tampered pending state")
                if age > MAX_PENDING_AGE_SECONDS:
                    raise SolanaAnchorError(
                        "pending anchor state entry is older "
                        "than the pending expiry bound; inspect "
                        "the anchor on-chain and clear the "
                        "pending state manually instead of "
                        "waiting on it forever")
            if entry["last_valid_block_height"] > \
                    self._block_height() \
                    + MAX_PENDING_HEIGHT_SKEW:
                raise SolanaAnchorError(
                    "pending anchor state entry "
                    "last_valid_block_height is implausibly far "
                    "in the future; refusing to publish over "
                    "tampered pending state")
        self._pending = {
            seq: self._pending_entry_to_record(entry)
            for seq, entry in entries.items()}

    @staticmethod
    def _pending_predicate_matches(entry: dict,
                                   predicate: dict) -> bool:
        # An empty predicate identifies nothing and removes
        # nothing: cleanup only ever removes an entry matched
        # by tx signature and/or checkpoint hash (S3).
        return bool(predicate) and all(
            entry.get(key) == value
            for key, value in predicate.items())

    def _persist_pending(self, *, upserts=None, removals=None,
                         require_lock: bool = False) -> bool:
        if self._pending_state_path is not None:
            with _pending_lock(self._pending_state_path):
                return self._persist_pending_locked(
                    upserts=upserts, removals=removals,
                    require_lock=require_lock)
        return self._persist_pending_locked(
            upserts=upserts, removals=removals,
            require_lock=require_lock)

    def _persist_pending_locked(self, *, upserts=None,
                                removals=None,
                                require_lock: bool = False
                                ) -> bool:
        """Merge-write pending state (audit ee34709 S3).

        Re-reads on-disk entries and merges: removals apply
        only to entries matching their predicate (own tx
        signature / checkpoint hash), upserts refuse over a
        different on-disk entry for the seq, and every other
        on-disk entry is preserved verbatim. Never rewrites
        the file from stale in-memory state. When this
        instance is inside a publish critical section whose
        lock ownership is lost, it does not write at all --
        an aborting holder must not clobber the current
        holder's entries; with ``require_lock`` (pre-send
        persist) that loss raises instead, aborting before
        any fee. Returns False only when a non-required
        write was skipped on lock loss (the entry stays for
        later reconciliation, fail-closed).

        Install is compare-and-swap, never an unconditional
        replace over the live path (audit 8900ae7 N5: a
        holder pausing between its final compare-read and
        os.replace let a stealer persist seq2, then erased
        it). Each attempt: union-read live file + merge-
        claim leftovers, merge, write the merged state to a
        private staging file, atomically rename the live
        file aside to a unique claim name and verify the
        claimed bytes exactly match the base live file
        (any change -- entries added or removed -- means
        re-merge, claim kept for the union read), then
        install staging with os.link -- which fails rather than clobbering if a new live
        file appeared in the window, again re-merging.
        Only after a successful install are the claim files
        this merge incorporated unlinked (before that, a
        crash leaves them union-readable, so no entry is
        lost). Removals also install a tombstone (v3
        ``removed``): a concurrent merge union-reading in
        the install-to-unlink window, or a claim whose
        unlink failed, cannot resurrect a cleared entry,
        and success is not returned while claim cleanup is
        outstanding (audit 741b33f B8). Same-process writers
        serialise on a per-path lock; cross-process CAS
        losers back off and re-merge rather than erroring
        with entries lost (B9). A pause at any seam --
        staging replace, rename-aside, link, unlink --
        therefore re-merges the other holder's entries
        instead of erasing or resurrecting them.
        """
        upserts = upserts or {}
        removals = removals or {}
        if self._pending_state_path is None:
            # Explicit no-reconciliation shape: memory only.
            for seq, predicate in removals.items():
                current = self._pending.get(seq)
                if current is not None and \
                        self._pending_predicate_matches(
                            current, predicate):
                    del self._pending[seq]
            for seq, record in upserts.items():
                current = self._pending.get(seq)
                if current is not None and (
                        current["tx_signature"]
                        != record["tx_signature"]
                        or current["checkpoint_hash"]
                        != record["checkpoint_hash"]):
                    raise SolanaAnchorError(
                        f"conflicting pending entry for seq "
                        f"{seq} (tx {current['tx_signature']}); "
                        "refusing to publish over it")
                self._pending[seq] = dict(record)
            return True
        handle = self._active_lock_handle
        if require_lock and handle is None:
            raise SolanaAnchorError(
                "pending persist requires the publish lock; "
                "refusing to write pending state outside the "
                "critical section")
        if handle is not None and \
                not self._lock_ownership_valid(handle):
            if require_lock:
                raise SolanaAnchorError(
                    "publish lock ownership lost before "
                    "pending persist; aborting before any fee "
                    "instead of racing the current lock holder")
            return False
        path = self._pending_guard_path()
        import tempfile
        claims: list = []
        for _attempt in range(64):
            if _attempt:
                # Back off under contention (B9): CAS losers
                # re-merge instead of erroring with their
                # entries lost; 64 attempts bounds a genuinely
                # wedged state fail-closed.
                time.sleep(min(0.001 * _attempt, 0.02))
            raw, disk, claims, disk_removed = \
                self._read_pending_state()
            # Normalize legacy entries (submitted_at filled)
            # so a preserved entry stays valid in v3 shape.
            merged = {
                seq: self._pending_record_to_entry(
                    seq, self._pending_entry_to_record(entry))
                for seq, entry in disk.items()}
            # Tombstones carry while claim files exist that
            # might still resurrect a cleared entry; a merge
            # reading no claims prunes them (any stale writer
            # then CAS-fails and re-merges) (B8).
            removed = list(disk_removed) if claims else []
            for seq, predicate in removals.items():
                current = merged.get(seq)
                if current is not None and \
                        self._pending_predicate_matches(
                            current, predicate):
                    del merged[seq]
                    tombstone = {
                        "seq": seq,
                        "tx_signature":
                            current["tx_signature"],
                        "checkpoint_hash":
                            current["checkpoint_hash"]}
                    if tombstone not in removed:
                        removed.append(tombstone)
                elif predicate:
                    # Entry already absent from the union, but
                    # a stale claim may still surface it in a
                    # concurrent merge: tombstone the identity
                    # the caller named.
                    tombstone = {
                        "seq": seq,
                        "tx_signature":
                            predicate.get("tx_signature"),
                        "checkpoint_hash":
                            predicate.get("checkpoint_hash")}
                    if tombstone not in removed:
                        removed.append(tombstone)
            for seq, record in upserts.items():
                entry = self._pending_record_to_entry(seq, record)
                current = merged.get(seq)
                if current is not None and current != entry:
                    # A prior attempt may have renamed the
                    # live file aside; put a claim back so
                    # the conflicting state sits at the
                    # canonical path, not only in a claim.
                    self._restore_pending_claim(path, claims)
                    raise SolanaAnchorError(
                        f"conflicting submitted-unconfirmed "
                        f"pending entry for seq {seq} on disk "
                        f"(tx {current['tx_signature']}, hash "
                        f"{current['checkpoint_hash']}); "
                        "refusing to publish/send over it -- "
                        "reconcile the pending anchor first")
                merged[seq] = entry
            # A tombstone never coexists with a merged entry
            # it matches: that entry is intentionally present
            # (live-sourced or explicitly re-upserted), and a
            # matching pair renamed into a claim would make
            # the union read suppress a live entry (B8).
            removed = [
                t for t in removed
                if not any(self._tombstone_matches(t, entry)
                           for entry in merged.values())]
            state = {"format": PENDING_FORMAT,
                     "anchoring_pubkey":
                         self.anchoring_pubkey_b58,
                     "entries": {
                         str(seq): merged[seq]
                         for seq in sorted(merged)},
                     "removed": removed}
            data = canonical(state).encode("utf-8")
            fd, tmp = tempfile.mkstemp(
                dir=str(path.parent),
                prefix=".anchor-pending-", suffix=".tmp")
            staging = path.parent / (
                ".anchor-pending-stage-"
                + secrets.token_hex(8))
            claim = None
            installed = False
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                    fh.flush()
                    os.fsync(fh.fileno())
                if handle is not None and \
                        not self._lock_ownership_valid(handle):
                    # Lost the lock mid-write: do not install.
                    if require_lock:
                        raise SolanaAnchorError(
                            "publish lock ownership lost "
                            "during pending persist; aborting "
                            "before any fee")
                    return False
                # Stage under a private unique name. This
                # replace never targets the live path, so a
                # pause here (stealer persists meanwhile) is
                # caught by the claim verification / link
                # below and re-merged, not clobbered (N5).
                os.replace(tmp, staging)
                tmp = None
                os.chmod(staging, 0o600)
                # Rename the live file aside and verify what
                # we actually claimed matches our merge base.
                claim = path.parent / (
                    self._pending_claim_prefix(path)
                    + secrets.token_hex(8))
                try:
                    os.rename(path, claim)
                except FileNotFoundError:
                    claim = None
                if claim is not None:
                    if not claim.exists() \
                            and not claim.is_symlink():
                        # Another holder incorporated and
                        # cleaned our claim; its installed
                        # state is the new base. Re-merge.
                        continue
                    if claim.is_symlink() \
                            or not claim.is_file():
                        raise SolanaAnchorError(
                            "pending anchor state was swapped "
                            "for a non-regular file during "
                            "merge; refusing to publish over "
                            "it (claim left for inspection)")
                    try:
                        claimed_raw = claim.read_bytes()
                    except FileNotFoundError:
                        continue
                    if claimed_raw != raw:
                        # Live file changed after our base
                        # read -- entries added OR removed by
                        # another holder. A subset check would
                        # resurrect their removals, so require
                        # exact equality with the base bytes;
                        # keep the claim (union-readable; a
                        # corrupt claim refuses on re-read)
                        # and re-merge.
                        continue
                elif raw is not None:
                    # Live file vanished / was renamed aside
                    # by another holder after our base read;
                    # its entries are union-readable in their
                    # claim. Re-merge rather than installing
                    # over a base that no longer exists.
                    continue
                if handle is not None and \
                        not self._lock_ownership_valid(handle):
                    # Lost the lock after rename-aside:
                    # restore the claimed file if the live
                    # path is still absent, else leave the
                    # claim union-readable. Install nothing.
                    if claim is not None:
                        try:
                            os.link(claim, path)
                            os.unlink(claim)
                            claim = None
                        except OSError:
                            pass
                    if require_lock:
                        raise SolanaAnchorError(
                            "publish lock ownership lost "
                            "during pending persist; aborting "
                            "before any fee")
                    return False
                try:
                    # No-clobber install: a live file that
                    # appeared in the rename window (another
                    # holder's entry) fails the link and is
                    # re-merged, never erased (N5).
                    os.link(staging, path)
                except FileExistsError:
                    continue
                installed = True
                try:
                    os.chmod(path, 0o600)
                except OSError:
                    # Renamed aside by a concurrent merge
                    # already; staging was 0600, so the
                    # installed file is too (B9).
                    pass
                # Incorporated claims are unlinked only now:
                # earlier would lose entries on crash. A
                # leftover claim no longer resurrects cleared
                # entries (tombstones suppress them, B8), but
                # success is still not claimed while cleanup
                # is outstanding: a failed unlink retries the
                # merge, and only exhaustion raises.
                for incorporated in claims + (
                        [claim] if claim is not None else []):
                    try:
                        os.unlink(incorporated)
                    except FileNotFoundError:
                        pass
                    except OSError:
                        installed = False
                claim = None
            except SolanaAnchorError:
                raise
            except OSError as exc:
                raise SolanaAnchorError(
                    f"pending anchor state unwritable: {exc}; "
                    "refusing to send without a persisted "
                    "pending record") from None
            finally:
                for leftover in (tmp, staging):
                    if leftover is not None:
                        try:
                            os.unlink(leftover)
                        except OSError:
                            pass
            if not installed:
                continue
            self._pending = {
                seq: self._pending_entry_to_record(entry)
                for seq, entry in merged.items()}
            for seq, record in upserts.items():
                self._pending[seq] = dict(record)
            return True
        self._restore_pending_claim(path, claims)
        raise SolanaAnchorError(
            "pending anchor state kept changing under merge; "
            "refusing to publish over concurrently-written "
            "pending state")

    @staticmethod
    def _restore_pending_claim(path: Path, claims) -> None:
        """Best-effort: if a failed/exhausted merge left the
        live path absent with entries only in claim files,
        link one claim back to the live path (no-clobber).
        Remaining claims stay union-readable; internal reads
        union either way, this just returns state to the
        canonical location where possible."""
        if path.exists() or path.is_symlink():
            return
        for claim in claims:
            try:
                os.link(claim, path)
                os.unlink(claim)
                return
            except OSError:
                continue

    def _clear_pending(self, seq: int, *,
                       tx_signature: str | None = None,
                       checkpoint_hash: str | None = None,
                       ) -> bool:
        """Remove only our own pending entry for ``seq``
        (matched by tx signature and/or checkpoint hash;
        defaults to the in-memory entry's signature). An
        entry another holder wrote is preserved, and on lock
        loss nothing is written at all (S3)."""
        predicate = {}
        if tx_signature is not None:
            predicate["tx_signature"] = tx_signature
        if checkpoint_hash is not None:
            predicate["checkpoint_hash"] = checkpoint_hash
        if not predicate:
            current = self._pending.get(seq)
            if current is None:
                return False
            predicate = {
                "tx_signature": current["tx_signature"]}
        return self._persist_pending(
            removals={seq: predicate})

    # -- cross-process publish lock (N3/M3, ee34709 S4):
    # ownership token, fd heartbeat, rename-and-check steal
    # and release, token+freshness validation before send.
    def _lock_path(self) -> Path:
        state_path = self._pending_guard_path()
        return state_path.with_name(state_path.name + ".lock")

    @staticmethod
    def _read_lock(lock_path: Path):
        """(token_or_None, heartbeat_mtime) for a lockfile.
        Legacy/plain content has no token; its mtime is the
        only heartbeat. Unreadable/missing -> (None, None).
        Reads are size-capped: a huge planted lockfile must
        not be a memory lever for every waiter/heartbeat."""
        try:
            with open(lock_path, "rb") as fh:
                raw = fh.read(65537)
            mtime = lock_path.stat().st_mtime
        except OSError:
            return None, None
        if len(raw) > 65536:
            return None, mtime
        token = None
        try:
            parsed = strict_json(raw)
            if isinstance(parsed, dict) \
                    and isinstance(parsed.get("token"), str):
                token = parsed["token"]
        except Exception:
            token = None
        return token, mtime

    def _acquire_file_lock(self):
        """Cross-process publish lock beside the pending state
        (audits 269a036 N3, a3d4844 M3, ee34709 S4). The
        lockfile carries a random ownership token, pid,
        anchoring pubkey, and acquisition time; a heartbeat
        thread refreshes the held inode's mtime via its open
        fd while held so a live holder never goes stale (and
        a stale holder's heartbeat can never refresh a
        successor's lock at the path). Stealing a stale lock
        is rename-and-check: the stale file is atomically
        renamed aside and re-examined; if it turned out fresh
        (heartbeat raced us) it is restored and we keep
        waiting. Returns a lock handle dict, or None when no
        pending path is configured (explicit
        no-reconciliation shape; in-process lock still
        applies). ``lock_stale_seconds=0`` disables heartbeat
        and freshness checks: the lock is instantly stealable
        and only the pending-conflict refusal protects the
        send path -- a documented footgun, not a safe shape.
        """
        if self._pending_state_path is None:
            return None
        lock_path = self._lock_path()
        if lock_path.is_symlink():
            raise SolanaAnchorError(
                "refusing publish lock through a symlink")
        token = secrets.token_hex(16)
        content = canonical({
            "format": "super-zyel/anchor-publish-lock v1",
            "token": token, "pid": os.getpid(),
            "anchoring_pubkey": self.anchoring_pubkey_b58,
            "acquired_at": time.time()}).encode("utf-8")
        deadline = time.monotonic() + self._lock_timeout_seconds
        while True:
            try:
                fd = os.open(lock_path,
                             os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                             0o600)
            except FileExistsError:
                _tok, mtime = self._read_lock(lock_path)
                now = time.time()
                age = None if mtime is None else now - mtime
                if age is not None \
                        and age > self._lock_stale_seconds:
                    # Rename-and-check steal: only the process
                    # that wins the rename may proceed, and
                    # only if the renamed file is still stale.
                    claim = lock_path.with_name(
                        lock_path.name + f".steal-{token}")
                    try:
                        os.rename(lock_path, claim)
                    except OSError:
                        continue
                    _ctok, cmtime = self._read_lock(claim)
                    cage = None if cmtime is None \
                        else time.time() - cmtime
                    if cage is not None and cage <= \
                            self._lock_stale_seconds:
                        # It was alive after all: restore it
                        # and keep waiting; never break a live
                        # holder's exclusion silently. If a
                        # third party grabbed the free slot
                        # before link-back, the original
                        # holder's lock is gone and it fails
                        # closed at validation (exclusion/
                        # availability break, not double-pay:
                        # the pending entry still refuses a
                        # conflicting publish).
                        for _retry in range(5):
                            try:
                                os.link(claim, lock_path)
                                break
                            except FileExistsError:
                                time.sleep(0.01)
                            except OSError:
                                break
                        try:
                            claim.unlink()
                        except OSError:
                            pass
                    else:
                        try:
                            claim.unlink()
                        except OSError:
                            pass
                    continue
                if time.monotonic() >= deadline:
                    raise SolanaAnchorError(
                        "publish lock held by another process "
                        f"({lock_path}); refusing to race a "
                        "concurrent publish for the same "
                        "anchoring key")
                self._sleep(0.05)
                continue
            except OSError as exc:
                raise SolanaAnchorError(
                    f"publish lock unavailable: {exc}") from None
            try:
                os.write(fd, content)
                os.fsync(fd)
            except OSError as exc:
                os.close(fd)
                try:
                    lock_path.unlink()
                except OSError:
                    pass
                raise SolanaAnchorError(
                    f"publish lock unavailable: {exc}") from None
            # Keep fd open for the heartbeat: utime(fd)
            # refreshes OUR inode even if the path now names
            # a successor's lock (S4 check-then-act closure).
            handle = {"path": lock_path, "token": token,
                      "lost": False, "stop": threading.Event(),
                      "thread": None, "fd": fd}
            if self._lock_stale_seconds > 0:
                interval = max(
                    0.01, min(5.0,
                              self._lock_stale_seconds / 3))
                thread = threading.Thread(
                    target=self._lock_heartbeat,
                    args=(handle, interval), daemon=True)
                handle["thread"] = thread
                thread.start()
            return handle

    def _lock_heartbeat(self, handle, interval: float) -> None:
        """Refresh our lock inode's mtime while we still own
        the path; mark the handle lost when a different token
        owns it. A momentarily missing path (a releaser's or
        stealer's rename-and-check window) is not loss: skip
        the tick, validation decides. Refresh goes through
        the open fd, so a pause between the token read and
        the utime can only refresh our own (possibly already
        displaced) inode, never a successor's lock."""
        while not handle["stop"].wait(interval):
            token, _mtime = self._read_lock(handle["path"])
            if token is None:
                continue
            if token != handle["token"]:
                handle["lost"] = True
                return
            try:
                os.utime(handle["fd"], None)
            except OSError:
                handle["lost"] = True
                return

    def _lock_ownership_valid(self, handle) -> bool:
        """Token still ours at the path and not marked lost.
        Freshness is separate (_validate_lock_ownership):
        pending merge-writes consult this; the pre-send path
        additionally requires a fresh heartbeat mtime."""
        if handle is None:
            return True
        if handle.get("lost"):
            return False
        token, _mtime = self._read_lock(handle["path"])
        return token == handle["token"]

    def _validate_lock_ownership(self, handle) -> None:
        """Re-validate immediately before sendTransaction
        (M3/S4): ownership token AND lock-mtime freshness.
        A holder whose lock was stolen, or whose heartbeat
        went stale (process paused past the stale bound, so
        the lock is stealable even if not yet stolen), aborts
        before paying instead of racing the next holder. A
        future mtime (clock skew) counts as fresh while the
        token is ours. Irreducible: a pause between this
        final validation and the RPC send itself cannot be
        closed by a file lock; the pre-written pending entry
        (stealer refuses over it) and the post-send poison
        re-check are the mitigations, documented in the
        module docstring."""
        if handle is None:
            return
        token, mtime = self._read_lock(handle["path"])
        if handle.get("lost") or token != handle["token"]:
            raise SolanaAnchorError(
                "publish lock ownership lost before send "
                "(stolen or released by another process); "
                "aborting before any fee instead of racing "
                "the current lock holder")
        if self._lock_stale_seconds > 0 and mtime is not None:
            age = time.time() - mtime
            if age > self._lock_stale_seconds:
                raise SolanaAnchorError(
                    "publish lock heartbeat stale before send "
                    f"(lock mtime age {age:.1f}s exceeds "
                    f"lock_stale_seconds="
                    f"{self._lock_stale_seconds}); the lock is "
                    "stealable, aborting before any fee "
                    "instead of racing the next holder")

    @staticmethod
    def _release_file_lock(handle) -> None:
        """Release only a lock we still own, rename-and-check
        (M3/S4): atomically rename the lockfile aside, verify
        the token on the renamed file, and only then unlink
        it. If the renamed file is a successor's lock (we
        were displaced during a pause), restore it by
        link-back instead of deleting it; if a third party
        already holds the slot, the displaced holder fails
        closed at its own validation. Never check-then-unlink
        on the live path."""
        if handle is None:
            return
        handle["stop"].set()
        thread = handle.get("thread")
        if thread is not None:
            thread.join(timeout=2)
        claim = handle["path"].with_name(
            handle["path"].name
            + f".release-{handle['token']}")
        try:
            os.rename(handle["path"], claim)
        except OSError:
            claim = None  # already gone; nothing of ours
        if claim is not None:
            token, _mtime = SolanaAnchorProvider._read_lock(
                claim)
            if token != handle["token"]:
                # A successor's lock: put it back.
                for _retry in range(5):
                    try:
                        os.link(claim, handle["path"])
                        break
                    except FileExistsError:
                        time.sleep(0.01)
                    except OSError:
                        break
            try:
                claim.unlink()
            except OSError:
                pass
        fd = handle.get("fd")
        if fd is not None:
            handle["fd"] = None
            try:
                os.close(fd)
            except OSError:
                pass


    # -- AnchorProvider protocol
    def publish(self, checkpoint: dict) -> str:
        """Anchor a checkpoint hash on-chain. Returns the
        checkpoint hash (protocol shape) only once the anchor
        is confirmed; a submitted-but-unconfirmed anchor raises
        instead of reporting success (audit A2) -- use
        publish_record() for the labelled record. Idempotent
        for an identical existing anchor; conflicting anchor
        for the same seq is refused before any fee is spent."""
        record = self.publish_record(checkpoint)
        if record["status"] != "anchored":
            raise SolanaAnchorError(
                f"anchor for seq {record['seq']} submitted but "
                f"unconfirmed on {self.cluster} (tx "
                f"{record['tx_signature']}); not reporting it "
                "as anchored -- reconcile via publish_record() "
                "before paying again")
        return record["checkpoint_hash"]

    def publish_record(self, checkpoint: dict) -> dict:
        # M2: safe shape by default; no pending path means no
        # publish unless explicitly accepted + labelled.
        self._require_reconciliation_shape()
        # Serialise check+send per anchoring key (audit
        # 269a036 N3): in-process lock always, cross-process
        # lockfile beside the pending state. Two conflicting
        # publishes can no longer both pass the conflict
        # check and both anchor.
        with _publish_lock(self.anchoring_pubkey_b58):
            lock_handle = self._acquire_file_lock()
            self._active_lock_handle = lock_handle
            try:
                return self._publish_record_locked(
                    checkpoint, lock_handle)
            finally:
                self._active_lock_handle = None
                self._release_file_lock(lock_handle)

    def _assert_pending_entry_ours(self, seq: int,
                                   tx_signature: str,
                                   checkpoint_hash: str) -> None:
        """Pre-send pending re-check (S4): the entry we
        persisted before send must still be the on-disk entry
        for this seq. If it is gone or replaced, another
        holder took over (or state was cleared) during our
        pause -- abort before paying. Symmetrically, a
        stealer publishing a conflicting hash loads this
        entry first and refuses over it, which is what makes
        the pre-written pending entry close most of the
        pause-after-validate window."""
        if self._pending_state_path is None:
            return
        _raw, disk = self._read_pending_entries()
        entry = disk.get(seq)
        if entry is None or \
                entry["tx_signature"] != tx_signature or \
                entry["checkpoint_hash"] != checkpoint_hash:
            raise SolanaAnchorError(
                f"pending entry for seq {seq} changed before "
                "send (missing or replaced by another "
                "holder); aborting before any fee instead of "
                "racing a conflicting publish")

    def _publish_record_locked(self, checkpoint: dict,
                               lock_handle=None) -> dict:
        cluster = self._require_publishable_cluster()
        payload = anchor_payload(checkpoint, self._genesis_hash)
        # Persisted pending state is authoritative across
        # processes (N2); corrupted state fails here, before
        # any fee.
        self._load_pending()
        existing = self.fetch_record(payload["seq"])
        if existing is not None:
            if existing["checkpoint_hash"] \
                    != payload["checkpoint_hash"] or \
                    existing["signer_fingerprint"] \
                    != payload["signer_fingerprint"]:
                raise SolanaAnchorError(
                    f"conflicting anchor for seq {payload['seq']} "
                    f"already on {cluster}: "
                    f"{existing['checkpoint_hash']} (tx "
                    f"{existing['tx_signature']}); refusing to "
                    "publish a second, different anchor")
            # Clear only a pending entry for this same
            # anchored hash; a conflicting entry is not ours
            # to erase (S3).
            self._clear_pending(
                payload["seq"],
                checkpoint_hash=payload["checkpoint_hash"])
            return {**existing, "already_anchored": True,
                    "reconciliation":
                    self.reconciliation_label}
        pending = self._pending.get(payload["seq"])
        if pending is not None:
            if pending["checkpoint_hash"] \
                    != payload["checkpoint_hash"] or \
                    pending["signer_fingerprint"] \
                    != payload["signer_fingerprint"]:
                raise SolanaAnchorError(
                    f"conflicting submitted-unconfirmed anchor "
                    f"for seq {payload['seq']} (tx "
                    f"{pending['tx_signature']}); refusing to "
                    "publish a different anchor over it")
            reconciled = self._confirm(dict(pending))
            if reconciled["status"] == "anchored":
                self._clear_pending(
                    payload["seq"],
                    tx_signature=pending["tx_signature"])
                return {**reconciled, "already_anchored": True,
                        "reconciliation":
                        self.reconciliation_label}
            if self._block_height() \
                    <= pending["last_valid_block_height"]:
                return {**reconciled, "already_anchored": False,
                        "reconciliation":
                        self.reconciliation_label}
            # Provably expired: clear and resubmit exactly once.
            self._clear_pending(
                payload["seq"],
                tx_signature=pending["tx_signature"])
        if self.keypair is None:
            raise SolanaAnchorError(
                "publish requires the anchoring keypair; this "
                "provider is fetch-only (pinned pubkey)")
        balance = self.balance_lamports()
        if balance < MIN_ANCHOR_BALANCE_LAMPORTS:
            raise SolanaAnchorError(
                f"anchoring key {self.anchoring_pubkey_b58} holds "
                f"{balance} lamports on {self.cluster}, below "
                f"the {MIN_ANCHOR_BALANCE_LAMPORTS} needed for "
                "the memo fee; fund it (devnet: request_airdrop) "
                "and retry -- nothing was sent")
        memo = canonical(payload)
        blockhash, last_valid = self._recent_blockhash()
        tx = build_signed_memo_transaction(
            self.keypair, blockhash, memo)
        expected_sig = b58encode(tx[1:65])
        record = {"seq": payload["seq"],
                  "checkpoint_hash": payload["checkpoint_hash"],
                  "signer_fingerprint":
                      payload["signer_fingerprint"],
                  "tx_signature": expected_sig, "slot": None,
                  "block_time": None, "cluster": cluster,
                  "cluster_source": self._cluster_source,
                  "genesis_hash": self._genesis_hash,
                  "anchor_format": ANCHOR_FORMAT,
                  "cluster_binding": "genesis-bound",
                  "status": "submitted-unconfirmed",
                  "confirmation_status": None,
                  "last_valid_block_height": last_valid,
                  "anchoring_pubkey": self.anchoring_pubkey_b58,
                  "already_anchored": False,
                  "submitted_at": time.time(),
                  "reconciliation": self.reconciliation_label}
        # Persist BEFORE sending (N2/S4): even a crash or an
        # ambiguous send failure leaves a reconcilable pending
        # record instead of an invitation to pay again, and a
        # stealer acquiring the lock during a pause sees this
        # conflicting entry and refuses. The tx signature is
        # deterministic from our signed tx. Merge-write under
        # a still-valid lock; a conflicting on-disk entry or
        # lock loss aborts here, before any fee (S3).
        self._persist_pending(
            upserts={payload["seq"]: record},
            require_lock=lock_handle is not None)
        try:
            # As late as possible before send: ownership
            # token + heartbeat freshness, then the pending
            # entry still ours on disk, then ownership again.
            # Irreducible window between this final validation
            # and the RPC send is documented in the module
            # docstring; pending-conflict refusal by any
            # stealer + post-send poison detection mitigate it.
            self._validate_lock_ownership(lock_handle)
            self._assert_pending_entry_ours(
                payload["seq"], expected_sig,
                payload["checkpoint_hash"])
            self._validate_lock_ownership(lock_handle)
        except SolanaAnchorError:
            # Nothing was sent. Clear only our own entry, and
            # only if the lock is still ours -- on lock loss
            # _clear_pending writes nothing, leaving the entry
            # for the current holder to reconcile/refuse over
            # instead of clobbering its state (S3).
            self._clear_pending(
                payload["seq"], tx_signature=expected_sig)
            raise
        result = self._rpc("sendTransaction", [
            base64.b64encode(tx).decode("ascii"),
            {"encoding": "base64", "preflightCommitment": "confirmed",
             "maxRetries": 3}])
        if not isinstance(result, str) or not result:
            raise SolanaAnchorError(
                "RPC sendTransaction: malformed signature")
        try:
            if len(b58decode(result)) != 64:
                raise ValueError
        except ValueError:
            raise SolanaAnchorError(
                "RPC sendTransaction: signature is not 64-byte "
                "base58") from None
        if result != expected_sig:
            raise SolanaAnchorError(
                "RPC sendTransaction returned a signature that "
                "does not match the transaction we signed; "
                "refusing to report it as our anchor")
        confirmed = self._confirm(record)
        if confirmed["status"] == "anchored":
            self._clear_pending(
                payload["seq"], tx_signature=expected_sig)
            # Post-send re-check (N3/S4): lock ownership and
            # on-chain conflict, before reporting anchored.
            # If a racer outside our locks anchored a
            # different hash for this seq, surface the
            # poisoned seq now; if the lock was lost during
            # send/confirm, a conflicting publish may be in
            # flight even if not yet visible -- do not report
            # anchored, a republish reconciles the confirmed
            # anchor once the seq is settled.
            lock_lost = lock_handle is not None and not \
                self._lock_ownership_valid(lock_handle)
            try:
                visible = self.fetch_record(payload["seq"])
            except SolanaAnchorError as exc:
                raise SolanaAnchorError(
                    f"anchor for seq {payload['seq']} confirmed "
                    f"(tx {expected_sig}) but the post-send "
                    f"conflict re-check failed: {exc}; the seq "
                    "may be poisoned by a concurrent conflicting "
                    "anchor") from None
            if visible is not None and (
                    visible["checkpoint_hash"]
                    != payload["checkpoint_hash"] or
                    visible["signer_fingerprint"]
                    != payload["signer_fingerprint"]):
                raise SolanaAnchorError(
                    f"conflicting anchor for seq "
                    f"{payload['seq']} appeared during publish "
                    f"({visible['checkpoint_hash']} tx "
                    f"{visible['tx_signature']}); seq is "
                    "poisoned, not reporting anchored")
            if lock_lost:
                raise SolanaAnchorError(
                    f"anchor for seq {payload['seq']} confirmed "
                    f"(tx {expected_sig}) but publish lock "
                    "ownership was lost during send/confirm; "
                    "not reporting anchored until a republish "
                    "reconciles the seq (a conflicting publish "
                    "may be in flight)")
        return confirmed

    def fetch(self, seq: int) -> str | None:
        """Protocol shape: anchored checkpoint hash or None."""
        record = self.fetch_record(seq)
        return record["checkpoint_hash"] if record else None

    def fetch_record(self, seq: int, *,
                     search_limit: int = MAX_SIGNATURES_PAGE,
                     max_search_signatures: int | None = None,
                     ) -> dict | None:
        """Find the anchor for ``seq`` published by the pinned
        anchoring key, paginating the key's whole visible
        history with the ``before`` cursor (audit A3). Returns
        the anchor record, or None only when history is
        exhausted and no anchor exists. Hitting
        ``max_search_signatures`` first raises
        SolanaAnchorSearchIncomplete -- absence and
        conflict-freedom are unproven, and publish/verify must
        not treat that as "no anchor". Conflicting anchors
        (same seq, different hash, both from the pinned key)
        fail closed. Every listed transaction is fetched and
        re-verified: no memo-hint or err prefilter a lying RPC
        could use to hide an anchor (audit A7)."""
        if type(seq) is not int or seq < 1:
            raise ValueError("anchor seq must be a positive int")
        if type(search_limit) is not int or not (
                1 <= search_limit <= MAX_SIGNATURES_PAGE):
            raise ValueError("search_limit (page size) out of "
                             "range")
        if max_search_signatures is None:
            max_search_signatures = self._max_search_signatures
        if type(max_search_signatures) is not int \
                or max_search_signatures < 1:
            raise ValueError("max_search_signatures must be a "
                             "positive int")
        self.identify_cluster(refresh=True)
        found = None
        seen: set[str] = set()
        cursor = None
        scanned = 0
        while True:
            opts = {"limit": search_limit,
                    "commitment": "confirmed"}
            if cursor is not None:
                opts["before"] = cursor
            signatures = self._rpc("getSignaturesForAddress", [
                self.anchoring_pubkey_b58, opts])
            if not isinstance(signatures, list):
                raise SolanaAnchorError(
                    "RPC getSignaturesForAddress: result is not "
                    "a list")
            if len(signatures) > search_limit:
                raise SolanaAnchorError(
                    "RPC getSignaturesForAddress: page exceeds "
                    "requested limit")
            page_sigs = []
            for entry in signatures:
                if not isinstance(entry, dict):
                    raise SolanaAnchorError(
                        "RPC getSignaturesForAddress: malformed "
                        "entry")
                sig = entry.get("signature")
                if not isinstance(sig, str) or not sig:
                    raise SolanaAnchorError(
                        "RPC getSignaturesForAddress: entry "
                        "without signature")
                try:
                    if len(b58decode(sig)) != 64:
                        raise ValueError
                except ValueError:
                    raise SolanaAnchorError(
                        "RPC getSignaturesForAddress: signature "
                        "is not 64-byte base58") from None
                page_sigs.append(sig)
            fresh = [s for s in page_sigs if s not in seen]
            if signatures and not fresh:
                raise SolanaAnchorSearchIncomplete(
                    "anchor search incomplete: signature listing "
                    "made no progress (repeated page); absence "
                    f"of an anchor for seq {seq} is unproven")
            for sig in fresh:
                seen.add(sig)
                scanned += 1
                if scanned > max_search_signatures:
                    raise SolanaAnchorSearchIncomplete(
                        "anchor search incomplete: scanned "
                        f"{max_search_signatures} signatures "
                        "without exhausting the anchoring key's "
                        f"history; absence of an anchor for seq "
                        f"{seq} is unproven")
                record = self._anchor_from_transaction(sig)
                if record is None or record["seq"] != seq:
                    continue
                if found is not None and (
                        found["checkpoint_hash"]
                        != record["checkpoint_hash"] or
                        found["signer_fingerprint"]
                        != record["signer_fingerprint"]):
                    raise SolanaAnchorError(
                        f"conflicting anchors for seq {seq} "
                        f"from anchoring key "
                        f"{self.anchoring_pubkey_b58} on "
                        f"{self.cluster}: "
                        f"{found['checkpoint_hash']} (tx "
                        f"{found['tx_signature']}) vs "
                        f"{record['checkpoint_hash']} (tx "
                        f"{record['tx_signature']}); refusing to "
                        "pick a winner")
                if found is None:
                    found = record
            if len(signatures) < search_limit:
                return found  # history exhausted
            cursor = page_sigs[-1]

    def _anchor_from_transaction(self, signature: str) -> dict | None:
        """Fetch one transaction and extract our anchor memo,
        or None when the tx carries no anchor memo from the
        pinned key. Malformed RPC shapes fail closed; a memo
        from another signer or another program is simply not
        our anchor (ignored, never credited). Two conflicting
        anchor memos in one transaction fail closed instead of
        first-wins (audit A6)."""
        result = self._rpc("getTransaction", [
            signature,
            {"encoding": "json", "commitment": "confirmed",
             "maxSupportedTransactionVersion": 0}])
        if result is None:
            return None  # not visible (yet); anchors nothing
        if not isinstance(result, dict):
            raise SolanaAnchorError(
                "RPC getTransaction: result is not an object")
        meta = result.get("meta")
        if not isinstance(meta, dict):
            raise SolanaAnchorError(
                "RPC getTransaction: malformed meta")
        if meta.get("err") is not None:
            return None  # failed tx anchors nothing (meta is
            # part of the fetched tx, not a listing hint)
        tx = result.get("transaction")
        if not isinstance(tx, dict):
            raise SolanaAnchorError(
                "RPC getTransaction: missing transaction")
        message = tx.get("message")
        signatures = tx.get("signatures")
        if not isinstance(message, dict) \
                or not isinstance(signatures, list) \
                or not signatures:
            raise SolanaAnchorError(
                "RPC getTransaction: malformed message/signatures")
        account_keys = message.get("accountKeys")
        instructions = message.get("instructions")
        header = message.get("header")
        if not isinstance(account_keys, list) \
                or not all(isinstance(k, str) for k in account_keys) \
                or not isinstance(instructions, list) \
                or not isinstance(header, dict):
            raise SolanaAnchorError(
                "RPC getTransaction: malformed account keys / "
                "instructions / header")
        num_signers = header.get("numRequiredSignatures")
        if type(num_signers) is not int or not (
                1 <= num_signers <= len(account_keys)) \
                or len(signatures) < num_signers:
            raise SolanaAnchorError(
                "RPC getTransaction: signer count inconsistent")
        signer_keys = account_keys[:num_signers]
        if self.anchoring_pubkey_b58 not in signer_keys:
            return None  # someone else's memo; not our anchor
        signer_index = signer_keys.index(
            self.anchoring_pubkey_b58)
        # Re-verify the anchoring key's signature locally over
        # the serialized message the RPC describes. A lying RPC
        # cannot invent an anchor without the private key.
        # (Legacy messages only: our anchors are legacy txs. A
        # versioned tx claiming our memo is not credited.)
        if "addressTableLookups" in message:
            return None
        message_bytes = self._serialize_message(
            message, account_keys, instructions, header)
        if message_bytes is None:
            return None
        sig_b58 = signatures[signer_index]
        if not isinstance(sig_b58, str):
            raise SolanaAnchorError(
                "RPC getTransaction: malformed signature entry")
        try:
            sig_raw = b58decode(sig_b58)
        except ValueError:
            raise SolanaAnchorError(
                "RPC getTransaction: signature is not base58") \
                from None
        if len(sig_raw) != 64 or not ed25519_verify(
                self._pubkey, message_bytes, sig_raw):
            raise SolanaAnchorError(
                "RPC getTransaction: anchoring key signature "
                "does not verify over the described message; "
                "refusing RPC-asserted anchor")
        if b58encode(sig_raw) != signature \
                and signer_index == 0:
            raise SolanaAnchorError(
                "RPC getTransaction: fee-payer signature does "
                "not match the requested signature")
        slot = result.get("slot")
        block_time = result.get("blockTime")
        if slot is not None and type(slot) is not int:
            raise SolanaAnchorError(
                "RPC getTransaction: malformed slot")
        if block_time is not None and type(block_time) is not int:
            raise SolanaAnchorError(
                "RPC getTransaction: malformed blockTime")
        payloads = []
        for instruction in instructions:
            if not isinstance(instruction, dict):
                raise SolanaAnchorError(
                    "RPC getTransaction: malformed instruction")
            program_index = instruction.get("programIdIndex")
            if type(program_index) is not int or not (
                    0 <= program_index < len(account_keys)):
                raise SolanaAnchorError(
                    "RPC getTransaction: instruction program "
                    "index out of range")
            if account_keys[program_index] != MEMO_PROGRAM_ID:
                continue  # wrong program: not a memo anchor
            accounts = instruction.get("accounts")
            data_b58 = instruction.get("data")
            if not isinstance(accounts, list) \
                    or not all(type(a) is int for a in accounts) \
                    or not isinstance(data_b58, str):
                raise SolanaAnchorError(
                    "RPC getTransaction: malformed memo "
                    "instruction")
            if signer_index not in accounts:
                continue  # memo not attributed to anchoring key
            try:
                memo_bytes = b58decode(data_b58) if data_b58 \
                    else b""
            except ValueError:
                continue  # undecodable memo data: not our anchor
            try:
                memo_text = memo_bytes.decode("utf-8")
            except UnicodeDecodeError:
                continue
            payload = parse_anchor_memo(memo_text)
            if payload is None:
                continue
            if payload["format"] == ANCHOR_FORMAT and \
                    payload["genesis_hash"] != self._genesis_hash:
                continue  # bound to another cluster; not an
                # anchor on this one (audit A5)
            payloads.append(payload)
        if not payloads:
            return None
        # Intra-tx identity is (seq, hash, fingerprint), like
        # the cross-tx rule: a v1+v2 pair for the SAME anchor
        # is the migration shape, idempotent, not a conflict
        # (audit 269a036 L1); a different hash/fingerprint in
        # one tx still fails closed (audit A6). Prefer the
        # genesis-bound v2 payload when both are present.
        identities = {(p["seq"], p["checkpoint_hash"],
                       p["signer_fingerprint"]) for p in payloads}
        if len(identities) > 1:
            raise SolanaAnchorError(
                f"conflicting anchor memos inside one "
                f"transaction {signature} from anchoring key "
                f"{self.anchoring_pubkey_b58}; refusing "
                "first-wins (audit A6)")
        payload = next(
            (p for p in payloads
             if p["format"] == ANCHOR_FORMAT), payloads[0])
        legacy = payload["format"] == LEGACY_ANCHOR_FORMAT
        return {"seq": payload["seq"],
                "checkpoint_hash": payload["checkpoint_hash"],
                "signer_fingerprint":
                    payload["signer_fingerprint"],
                "tx_signature": signature,
                "slot": slot, "block_time": block_time,
                "cluster": self.cluster,
                "cluster_source": self._cluster_source,
                "genesis_hash": self._genesis_hash,
                "anchor_format": payload["format"],
                "cluster_binding": "legacy-unbound" if legacy
                else "genesis-bound",
                "status": "anchored",
                "confirmation_status": "confirmed",
                "anchoring_pubkey":
                    self.anchoring_pubkey_b58,
                # Verifier-checked evidence (audit 269a036
                # N1): the signed message + signature + memo,
                # so verify_bundle can re-verify without
                # trusting this provider's say-so.
                "evidence": {
                    "message_b64": base64.b64encode(
                        message_bytes).decode("ascii"),
                    "signature_b58": b58encode(sig_raw),
                    "memo": canonical(payload)}}

    @staticmethod
    def _serialize_message(message, account_keys, instructions,
                           header) -> bytes | None:
        """Re-serialize a legacy message from RPC JSON for local
        signature verification. Returns None when the described
        message is outside the legacy shape we can reproduce
        exactly (then no anchor credit is given)."""
        try:
            num_sig = header["numRequiredSignatures"]
            num_ro_signed = header["numReadonlySignedAccounts"]
            num_ro_unsigned = header["numReadonlyUnsignedAccounts"]
            blockhash = b58decode(message["recentBlockhash"])
            keys = [b58decode(k) for k in account_keys]
        except (KeyError, TypeError, ValueError):
            raise SolanaAnchorError(
                "RPC getTransaction: malformed header/blockhash/"
                "keys") from None
        if any(type(v) is not int or not 0 <= v <= 255 for v in (
                num_sig, num_ro_signed, num_ro_unsigned)) \
                or len(blockhash) != 32 \
                or any(len(k) != 32 for k in keys):
            raise SolanaAnchorError(
                "RPC getTransaction: malformed header/blockhash/"
                "keys")
        if len(keys) > 0xFFFF or len(instructions) > 0xFFFF:
            raise SolanaAnchorError(
                "RPC getTransaction: message too large to "
                "re-serialize")
        out = bytearray([num_sig, num_ro_signed, num_ro_unsigned])
        out += _shortvec(len(keys))
        for key in keys:
            out += key
        out += blockhash
        out += _shortvec(len(instructions))
        for instruction in instructions:
            if not isinstance(instruction, dict):
                raise SolanaAnchorError(
                    "RPC getTransaction: malformed instruction")
            program_index = instruction.get("programIdIndex")
            accounts = instruction.get("accounts")
            data_b58 = instruction.get("data")
            if type(program_index) is not int \
                    or not 0 <= program_index <= 255 \
                    or not isinstance(accounts, list) \
                    or not all(type(a) is int and 0 <= a < 256
                               for a in accounts) \
                    or not isinstance(data_b58, str):
                raise SolanaAnchorError(
                    "RPC getTransaction: malformed instruction")
            try:
                data = b58decode(data_b58) if data_b58 else b""
            except ValueError:
                raise SolanaAnchorError(
                    "RPC getTransaction: instruction data is not "
                    "base58") from None
            if len(accounts) > 0xFFFF or len(data) > 0xFFFF:
                raise SolanaAnchorError(
                    "RPC getTransaction: instruction too large "
                    "to re-serialize")
            out.append(program_index)
            out += _shortvec(len(accounts))
            out += bytes(accounts)
            out += _shortvec(len(data))
            out += data
        return bytes(out)
