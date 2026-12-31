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
    ``pending_state_dir``/anchor-pending-<pubkey>.json, else
    beside the anchoring key file when the keypair was loaded
    from one -- and publish with NO derivable pending path is
    refused unless the operator explicitly passes
    ``accept_no_reconciliation=True``, labelled
    ``reconciliation: none-accepted-no-reconciliation`` in
    every publish record. A corrupted/tampered pending file
    fails closed before any fee. Publishers sharing one
    anchoring key must share one pending path (the derived
    shapes do); mismatched explicit paths cannot see each
    other's pending state, though a pending file written for
    a different pubkey/genesis is refused where detectable.
  * Publish check+send is serialised (audit 269a036 N3): an
    in-process lock per anchoring pubkey, plus a cross-process
    lockfile beside the pending state carrying an ownership
    token + heartbeat (audit a3d4844 M3): release removes
    only a lock the releaser still owns, a live holder's
    heartbeat keeps its lock from going stale, stealing is
    rename-and-check, and ownership is re-validated
    immediately before sendTransaction -- a holder that lost
    its lock aborts before paying. A post-send conflict
    re-check surfaces a poisoned seq instead of both racers
    reporting anchored.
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


PENDING_FORMAT = "super-zyel/anchor-pending v2"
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
        self._pending_state_dir = (
            Path(pending_state_dir)
            if pending_state_dir is not None else None)
        self._pending_state_path = (
            Path(pending_state_path)
            if pending_state_path is not None else None)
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
        # M2: derive the pending path deterministically so
        # every publisher for this key reconciles against the
        # same state by default. Explicit path wins, then an
        # explicit state dir (file named by pubkey), then
        # beside the key file the keypair was loaded from.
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
                self._pending_state_path = Path(
                    f"{source}.anchor-pending.json")
                self._pending_derivation = "key-file"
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
                    self._clear_pending(record["seq"])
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
                    self._clear_pending(record["seq"])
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
        state-dir, key-file, or None (no reconciliation)."""
        return self._pending_derivation

    @property
    def reconciliation_label(self) -> str:
        return ("persisted" if self._pending_state_path
                is not None
                else "none-accepted-no-reconciliation")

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
                "key file), so a submitted-but-unconfirmed "
                "anchor could not be reconciled by a new "
                "process and a republish could pay a second "
                "fee. Pass accept_no_reconciliation=True only "
                "if that risk is explicitly accepted; it is "
                "labelled in every publish record.")
        if self._pending_state_dir is not None:
            # Create the state dir on first publish (0700),
            # refusing symlinks; the pending guard then checks
            # the parent again before every write.
            parent = self._pending_state_dir
            if parent.is_symlink():
                raise SolanaAnchorError(
                    "refusing pending state dir through a "
                    "symlink")
            if not parent.exists():
                parent.mkdir(parents=True, mode=0o700)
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

    def _load_pending(self) -> None:
        """Merge persisted pending submissions into memory.
        Corrupted/mismatched state fails closed BEFORE any fee
        (audit 269a036 N2): a pending file we cannot parse is
        never treated as "nothing pending"."""
        if self._pending_state_path is None:
            return
        path = self._pending_guard_path()
        if not path.exists():
            return
        try:
            raw = path.read_bytes()
        except OSError as exc:
            raise SolanaAnchorError(
                f"pending anchor state unreadable: {exc}") \
                from None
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
        if not isinstance(state, dict) or set(state) != {
                "format", "anchoring_pubkey", "entries"} \
                or state.get("format") not in (
                    PENDING_FORMAT, PENDING_FORMAT_V1) \
                or state.get("anchoring_pubkey") \
                != self.anchoring_pubkey_b58 \
                or not isinstance(state.get("entries"), dict) \
                or len(state["entries"]) > MAX_PENDING_ENTRIES:
            raise SolanaAnchorError(
                "pending anchor state shape/pubkey mismatch; "
                "refusing to publish over it")
        legacy = state["format"] == PENDING_FORMAT_V1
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
            # LOW bounds: tampered far-future validity or
            # submitted_at must not park publish in
            # submitted-unconfirmed forever.
            if not legacy:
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
            self._pending[entry["seq"]] = {
                **entry, "slot": None, "block_time": None,
                "cluster_source": self._cluster_source,
                "anchor_format": ANCHOR_FORMAT,
                "cluster_binding": "genesis-bound",
                "status": "submitted-unconfirmed",
                "confirmation_status": None,
                "already_anchored": False}

    def _save_pending(self) -> None:
        """Atomically persist pending submissions (0600)."""
        if self._pending_state_path is None:
            return
        path = self._pending_guard_path()
        entries = {}
        for seq, record in sorted(self._pending.items()):
            entries[str(seq)] = {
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
                "anchoring_pubkey":
                    self.anchoring_pubkey_b58}
        state = {"format": PENDING_FORMAT,
                 "anchoring_pubkey": self.anchoring_pubkey_b58,
                 "entries": entries}
        data = canonical(state).encode("utf-8")
        import tempfile
        fd, tmp = tempfile.mkstemp(
            dir=str(path.parent), prefix=".anchor-pending-",
            suffix=".tmp")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
            os.chmod(path, 0o600)
        except OSError as exc:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise SolanaAnchorError(
                f"pending anchor state unwritable: {exc}; "
                "refusing to send without a persisted pending "
                "record") from None

    def _clear_pending(self, seq: int) -> None:
        if self._pending.pop(seq, None) is not None:
            self._save_pending()

    # -- cross-process publish lock (N3/M3): ownership token,
    # heartbeat, rename-and-check steal, token-checked release.
    def _lock_path(self) -> Path:
        state_path = self._pending_guard_path()
        return state_path.with_name(state_path.name + ".lock")

    @staticmethod
    def _read_lock(lock_path: Path):
        """(token_or_None, heartbeat_mtime) for a lockfile.
        Legacy/plain content has no token; its mtime is the
        only heartbeat. Unreadable/missing -> (None, None)."""
        try:
            raw = lock_path.read_bytes()
            mtime = lock_path.stat().st_mtime
        except OSError:
            return None, None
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
        (audits 269a036 N3, a3d4844 M3). The lockfile carries
        a random ownership token, pid, anchoring pubkey, and
        acquisition time; a heartbeat thread refreshes its
        mtime while held so a live holder never goes stale.
        Stealing a stale lock is rename-and-check: the stale
        file is atomically renamed aside and re-examined; if
        it turned out fresh (heartbeat raced us) it is
        restored and we keep waiting. Returns a lock handle
        dict, or None when no pending path is configured
        (explicit no-reconciliation shape; in-process lock
        still applies)."""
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
                        # (link back if the slot is free) and
                        # keep waiting; never break a live
                        # holder's exclusion silently.
                        try:
                            os.link(claim, lock_path)
                        except OSError:
                            pass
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
            with os.fdopen(fd, "wb") as fh:
                fh.write(content)
                fh.flush()
                os.fsync(fh.fileno())
            handle = {"path": lock_path, "token": token,
                      "lost": False, "stop": threading.Event(),
                      "thread": None}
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
        """Refresh lock mtime while we still own it; mark the
        handle lost the moment ownership is gone."""
        while not handle["stop"].wait(interval):
            token, _mtime = self._read_lock(handle["path"])
            if token != handle["token"]:
                handle["lost"] = True
                return
            try:
                os.utime(handle["path"], None)
            except OSError:
                handle["lost"] = True
                return

    def _validate_lock_ownership(self, handle) -> None:
        """Re-validate immediately before sendTransaction
        (M3): a holder whose lock was stolen/lost aborts
        before paying instead of racing the new holder."""
        if handle is None:
            return
        token, _mtime = self._read_lock(handle["path"])
        if handle.get("lost") or token != handle["token"]:
            raise SolanaAnchorError(
                "publish lock ownership lost before send "
                "(stolen or released by another process); "
                "aborting before any fee instead of racing "
                "the current lock holder")

    @staticmethod
    def _release_file_lock(handle) -> None:
        """Release only a lock we still own (M3): if the
        token no longer matches, the file is another holder's
        lock and must not be deleted."""
        if handle is None:
            return
        handle["stop"].set()
        thread = handle.get("thread")
        if thread is not None:
            thread.join(timeout=2)
        token, _mtime = SolanaAnchorProvider._read_lock(
            handle["path"])
        if token == handle["token"]:
            try:
                handle["path"].unlink()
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
            try:
                return self._publish_record_locked(
                    checkpoint, lock_handle)
            finally:
                self._release_file_lock(lock_handle)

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
            self._clear_pending(payload["seq"])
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
                self._clear_pending(payload["seq"])
                return {**reconciled, "already_anchored": True,
                        "reconciliation":
                        self.reconciliation_label}
            if self._block_height() \
                    <= pending["last_valid_block_height"]:
                return {**reconciled, "already_anchored": False,
                        "reconciliation":
                        self.reconciliation_label}
            # Provably expired: clear and resubmit exactly once.
            self._clear_pending(payload["seq"])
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
        # Persist BEFORE sending (N2): even a crash or an
        # ambiguous send failure leaves a reconcilable pending
        # record instead of an invitation to pay again. The
        # tx signature is deterministic from our signed tx.
        self._pending[payload["seq"]] = dict(record)
        self._save_pending()
        try:
            self._validate_lock_ownership(lock_handle)
        except SolanaAnchorError:
            # Nothing was sent: drop our own pending entry so
            # it cannot park a later publish, then abort.
            own = self._pending.get(payload["seq"])
            if own is not None and own.get("tx_signature") \
                    == expected_sig:
                self._clear_pending(payload["seq"])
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
            self._clear_pending(payload["seq"])
            # Post-send conflict re-check (N3): if a racer
            # outside our locks anchored a different hash for
            # this seq, surface the poisoned seq now instead
            # of reporting anchored.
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
