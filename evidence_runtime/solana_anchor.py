"""Solana anchoring provider (roadmap phase 4, DEVNET by default).

Phase 3 made checkpoints and proof bundles; what it could not do
is stop an operator from withholding or wholesale-replacing a
checkpoint, because nothing was published anywhere the operator
does not control. This module publishes exactly one value per
checkpoint -- its hash, plus seq and signer fingerprint as
metadata -- as a Solana memo transaction, and can fetch it back.

What goes on-chain, and nothing else:

    {"checkpoint_hash":"<sha256 hex>","format":"super-zyel/anchor v1",
     "seq":<int>,"signer_fingerprint":"<sha256 hex>"|null}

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
  * Default cluster is devnet. A mainnet-looking endpoint is
    REFUSED unless BOTH ``allow_mainnet=True`` and the
    ``SUPER_ZYEL_ALLOW_MAINNET=1`` environment acknowledgement
    are present, and mainnet is labelled in every record/result.
    This build was proven on devnet only; mainnet is not enabled
    by any shipped CLI path.
  * publish() fetches first: a conflicting anchor for the same
    seq is refused, an identical one is idempotent (no second
    transaction, no second fee).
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
import time
import urllib.error
import urllib.request

from .checkpoint import validate_checkpoint_shape
from .gate import strict_json
from .identity import KeyPair, ed25519_verify
from .schema import canonical

ANCHOR_FORMAT = "super-zyel/anchor v1"
MEMO_PROGRAM_ID = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr"
DEVNET_RPC = "https://api.devnet.solana.com"
TESTNET_RPC = "https://api.testnet.solana.com"
MAINNET_RPC = "https://api.mainnet-beta.solana.com"
MAINNET_ENV = "SUPER_ZYEL_ALLOW_MAINNET"
# One signature, no priority fee: the base fee is 5000 lamports.
# Require a little headroom so a fee change fails pre-flight
# with a clear message instead of on-chain.
MIN_ANCHOR_BALANCE_LAMPORTS = 10_000
DEFAULT_AIRDROP_LAMPORTS = 1_000_000_000  # 1 devnet SOL
MAX_RPC_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_SIGNATURES_SEARCH = 1000
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_B58_ALPHABET = ("123456789ABCDEFGHJKLMNPQRSTUVWXYZ"
                 "abcdefghijkmnopqrstuvwxyz")
_B58_INDEX = {c: i for i, c in enumerate(_B58_ALPHABET)}


class SolanaAnchorError(ValueError):
    """Anchoring failure: refused, unfunded, conflicting, or
    malformed/untrusted RPC data. Never a silent success."""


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
def anchor_payload(checkpoint: dict) -> dict:
    """The exact dict published on-chain for a checkpoint."""
    errors = validate_checkpoint_shape(checkpoint)
    if errors:
        raise ValueError(f"invalid checkpoint: {errors}")
    signer = checkpoint["signer"]
    return {
        "format": ANCHOR_FORMAT,
        "seq": checkpoint["seq"],
        "checkpoint_hash": checkpoint["hash"],
        "signer_fingerprint": signer["fingerprint"] if signer
        else None,
    }


def anchor_memo(checkpoint: dict) -> str:
    """Canonical compact memo string for a checkpoint."""
    return canonical(anchor_payload(checkpoint))


def parse_anchor_memo(text) -> dict | None:
    """Strict memo parse: exact canonical payload or None.

    A memo that is not byte-for-byte the canonical form of a
    well-shaped anchor payload is not an anchor, however close
    it looks. Returns the payload dict or None (not ours /
    malformed); never raises on memo content."""
    if not isinstance(text, str) or len(text) > 1024:
        return None
    try:
        payload = strict_json(text.encode("utf-8"))
    except (ValueError, RecursionError):
        return None
    if not isinstance(payload, dict) or set(payload) != {
            "format", "seq", "checkpoint_hash",
            "signer_fingerprint"}:
        return None
    if payload["format"] != ANCHOR_FORMAT:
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


def _cluster_of(rpc_url: str) -> str:
    lowered = rpc_url.lower()
    if "mainnet" in lowered:
        return "mainnet-beta"
    if "devnet" in lowered:
        return "devnet"
    if "testnet" in lowered:
        return "testnet"
    return "custom"


class SolanaAnchorProvider:
    """AnchorProvider over Solana memo transactions.

    ``keypair`` is required to publish; fetch-only verification
    needs just ``anchoring_pubkey`` (the pin). When both are
    given they must agree. ``transport`` is injectable for
    tests: callable(url, payload_dict) -> response_dict; the
    default is urllib JSON-RPC. No network happens at
    construction."""

    def __init__(self, keypair: KeyPair | None = None, *,
                 anchoring_pubkey=None,
                 rpc_url: str = DEVNET_RPC,
                 allow_mainnet: bool = False,
                 transport=None, timeout: float = 30.0):
        if not isinstance(rpc_url, str) or not rpc_url.startswith(
                ("https://", "http://")):
            raise ValueError("rpc_url must be an http(s) URL")
        if type(allow_mainnet) is not bool:
            raise ValueError("allow_mainnet must be a bool")
        self.rpc_url = rpc_url
        self.cluster = _cluster_of(rpc_url)
        if self.cluster == "mainnet-beta":
            if not allow_mainnet:
                raise SolanaAnchorError(
                    "mainnet-beta endpoint refused: anchoring is "
                    "devnet-only unless allow_mainnet=True AND "
                    f"{MAINNET_ENV}=1 are both set explicitly")
            if os.environ.get(MAINNET_ENV) != "1":
                raise SolanaAnchorError(
                    "mainnet-beta endpoint refused: "
                    f"{MAINNET_ENV}=1 acknowledgement is required "
                    "in addition to allow_mainnet=True")
        self.allow_mainnet = allow_mainnet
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

    def explorer_url(self, tx_signature: str) -> str:
        suffix = "" if self.cluster == "mainnet-beta" \
            else f"?cluster={self.cluster}"
        return (f"https://explorer.solana.com/tx/{tx_signature}"
                f"{suffix}")

    # -- RPC plumbing: every response shape-validated, fail closed
    def _rpc(self, method: str, params: list):
        self._rpc_id += 1
        payload = {"jsonrpc": "2.0", "id": self._rpc_id,
                   "method": method, "params": params}
        response = self._transport(self.rpc_url, payload)
        if not isinstance(response, dict):
            raise SolanaAnchorError(
                f"RPC {method}: response is not an object")
        if response.get("jsonrpc") != "2.0" \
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
        if self.cluster not in ("devnet", "testnet"):
            raise SolanaAnchorError(
                f"airdrop refused on cluster {self.cluster!r}: "
                "faucets exist on devnet/testnet only")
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

    def _recent_blockhash(self) -> bytes:
        result = self._rpc("getLatestBlockhash",
                           [{"commitment": "confirmed"}])
        value = result.get("value") if isinstance(result, dict) \
            else None
        blockhash = value.get("blockhash") if isinstance(
            value, dict) else None
        if not isinstance(blockhash, str):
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
        return raw

    # -- AnchorProvider protocol
    def publish(self, checkpoint: dict) -> str:
        """Anchor a checkpoint hash on-chain. Returns the
        checkpoint hash (protocol shape); the transaction
        signature is available via publish_record(). Idempotent
        for an identical existing anchor; conflicting anchor
        for the same seq is refused before any fee is spent."""
        return self.publish_record(checkpoint)["checkpoint_hash"]

    def publish_record(self, checkpoint: dict) -> dict:
        payload = anchor_payload(checkpoint)
        existing = self.fetch_record(payload["seq"])
        if existing is not None:
            if existing["checkpoint_hash"] \
                    != payload["checkpoint_hash"] or \
                    existing["signer_fingerprint"] \
                    != payload["signer_fingerprint"]:
                raise SolanaAnchorError(
                    f"conflicting anchor for seq {payload['seq']} "
                    f"already on {self.cluster}: "
                    f"{existing['checkpoint_hash']} (tx "
                    f"{existing['tx_signature']}); refusing to "
                    "publish a second, different anchor")
            return {**existing, "already_anchored": True}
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
        blockhash = self._recent_blockhash()
        tx = build_signed_memo_transaction(
            self.keypair, blockhash, memo)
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
        # The signature is deterministic from our signed tx;
        # an RPC returning a different one is not describing
        # our transaction.
        expected_sig = b58encode(tx[1:65])
        if result != expected_sig:
            raise SolanaAnchorError(
                "RPC sendTransaction returned a signature that "
                "does not match the transaction we signed; "
                "refusing to report it as our anchor")
        return {"seq": payload["seq"],
                "checkpoint_hash": payload["checkpoint_hash"],
                "signer_fingerprint":
                    payload["signer_fingerprint"],
                "tx_signature": result, "slot": None,
                "block_time": None, "cluster": self.cluster,
                "anchoring_pubkey": self.anchoring_pubkey_b58,
                "already_anchored": False}

    def fetch(self, seq: int) -> str | None:
        """Protocol shape: anchored checkpoint hash or None."""
        record = self.fetch_record(seq)
        return record["checkpoint_hash"] if record else None

    def fetch_record(self, seq: int, *,
                     search_limit: int = MAX_SIGNATURES_SEARCH,
                     ) -> dict | None:
        """Find the anchor for ``seq`` published by the pinned
        anchoring key. Returns {seq, checkpoint_hash,
        signer_fingerprint, tx_signature, slot, block_time,
        cluster, anchoring_pubkey} or None when no such anchor
        is visible. Conflicting anchors (same seq, different
        hash, both from the pinned key) fail closed."""
        if type(seq) is not int or seq < 1:
            raise ValueError("anchor seq must be a positive int")
        if type(search_limit) is not int or not (
                1 <= search_limit <= MAX_SIGNATURES_SEARCH):
            raise ValueError("search_limit out of range")
        signatures = self._rpc("getSignaturesForAddress", [
            self.anchoring_pubkey_b58,
            {"limit": search_limit, "commitment": "confirmed"}])
        if not isinstance(signatures, list):
            raise SolanaAnchorError(
                "RPC getSignaturesForAddress: result is not a "
                "list")
        found = None
        for entry in signatures:
            if not isinstance(entry, dict):
                raise SolanaAnchorError(
                    "RPC getSignaturesForAddress: malformed entry")
            if entry.get("err") is not None:
                continue  # failed tx anchors nothing
            sig = entry.get("signature")
            if not isinstance(sig, str) or not sig:
                raise SolanaAnchorError(
                    "RPC getSignaturesForAddress: entry without "
                    "signature")
            # Cheap pre-filter only: the memo field in the
            # signature listing is RPC-asserted; the transaction
            # itself is always fetched and re-verified below.
            memo_hint = entry.get("memo")
            if isinstance(memo_hint, str) and \
                    ANCHOR_FORMAT not in memo_hint:
                continue
            record = self._anchor_from_transaction(sig, entry)
            if record is None or record["seq"] != seq:
                continue
            if found is not None and (
                    found["checkpoint_hash"]
                    != record["checkpoint_hash"] or
                    found["signer_fingerprint"]
                    != record["signer_fingerprint"]):
                raise SolanaAnchorError(
                    f"conflicting anchors for seq {seq} from "
                    f"anchoring key {self.anchoring_pubkey_b58} "
                    f"on {self.cluster}: "
                    f"{found['checkpoint_hash']} (tx "
                    f"{found['tx_signature']}) vs "
                    f"{record['checkpoint_hash']} (tx "
                    f"{record['tx_signature']}); refusing to pick "
                    "a winner")
            if found is None:
                found = record
        return found

    def _anchor_from_transaction(self, signature: str,
                                 listing_entry: dict) -> dict | None:
        """Fetch one transaction and extract our anchor memo,
        or None when the tx carries no anchor memo from the
        pinned key. Malformed RPC shapes fail closed; a memo
        from another signer or another program is simply not
        our anchor (ignored, never credited)."""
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
        if isinstance(meta, dict) and meta.get("err") is not None:
            return None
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
            return {"seq": payload["seq"],
                    "checkpoint_hash":
                        payload["checkpoint_hash"],
                    "signer_fingerprint":
                        payload["signer_fingerprint"],
                    "tx_signature": signature,
                    "slot": slot, "block_time": block_time,
                    "cluster": self.cluster,
                    "anchoring_pubkey":
                        self.anchoring_pubkey_b58}
        return None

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
        if any(type(v) is not int or v < 0 for v in (
                num_sig, num_ro_signed, num_ro_unsigned)) \
                or len(blockhash) != 32 \
                or any(len(k) != 32 for k in keys):
            raise SolanaAnchorError(
                "RPC getTransaction: malformed header/blockhash/"
                "keys")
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
            out.append(program_index)
            out += _shortvec(len(accounts))
            out += bytes(accounts)
            out += _shortvec(len(data))
            out += data
        return bytes(out)
