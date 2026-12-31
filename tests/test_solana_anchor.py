"""Phase 4 Solana anchoring (devnet): mocked-RPC unit tests.

No network in the suite: a fake transport simulates the chain
(balance, blockhash, sendTransaction, signature listing,
getTransaction) closely enough that publish/fetch/verify run the
real serialization, signing, parsing, and signature
re-verification paths. The live devnet test is opt-in via
SUPER_ZYEL_LIVE_DEVNET=1 and skipped otherwise.
"""
import base64
import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from evidence_runtime.checkpoint import (
    LocalFileAnchorProvider, build_bundle, create_checkpoint,
    verify_bundle)
from evidence_runtime.cli import main, run_anchor_demo
from evidence_runtime.identity import IdentityRegistry, KeyPair
from evidence_runtime.schema import GENESIS, canonical, sha256_hex
from evidence_runtime.solana_anchor import (
    DEVNET_GENESIS_HASH, DEVNET_RPC, LEGACY_ANCHOR_FORMAT,
    MAINNET_GENESIS_HASH, MAINNET_RPC, MEMO_PROGRAM_ID,
    SolanaAnchorError, SolanaAnchorProvider,
    SolanaAnchorSearchIncomplete, anchor_memo, anchor_payload,
    b58decode, b58encode, build_memo_message,
    build_signed_memo_transaction, parse_anchor_memo)

NOW = datetime.now(timezone.utc).isoformat()
BLOCKHASH = bytes(range(32))


def records(store, notes):
    out, prev = [], GENESIS
    for i, note in enumerate(notes, start=1):
        rec = {"seq": i, "store": store, "note": note,
               "recorded_at": NOW, "prev_hash": prev}
        rec["hash"] = sha256_hex(canonical(rec))
        out.append(rec)
        prev = rec["hash"]
    return out


@pytest.fixture()
def checkpoint(tmp_path):
    registry = IdentityRegistry(tmp_path / "identities.jsonl")
    signer = KeyPair.generate()
    registry.register("operator", signer, role="human",
                      scopes=["checkpoint_sign"], timestamp=NOW,
                      genesis=True)
    stores = {"receipts": records("receipts", ["a", "b"]),
              "memory": records("memory", ["x"])}
    cp = create_checkpoint(
        stores, seq=1, signer_keypair=signer, signer_id="operator",
        identity_registry=registry,
        expected_genesis_fingerprint=signer.fingerprint,
        created_at=NOW)
    return cp, stores, signer


def _read_shortvec(data, offset):
    value, shift = 0, 0
    while True:
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, offset
        shift += 7


class FakeChain:
    """In-memory Solana JSON-RPC stand-in (legacy txs only)."""

    def __init__(self, balances=None):
        self.balances = dict(balances or {})
        self.txs = {}          # sig_b58 -> parsed tx dict
        self.order = []        # sigs, newest last
        self.slot = 1000
        self.airdrop_error = None
        self.sent = 0
        self.genesis_hash = DEVNET_GENESIS_HASH
        self.block_height = 1000
        self.last_valid_block_height = 1150
        # confirmed | never | processed (never confirms, height
        # stays valid) -- audit A2 confirmation paths.
        self.confirm_mode = "confirmed"
        self.memo_hint_override = {}   # sig -> listing memo
        self.err_listing_override = {}  # sig -> listing err
        self._bh_counter = 0
        self.dropped = set()   # sent in never mode: never lands
        self.unconfirmed = set()  # processed: invisible until
        # confirm_mode flips to confirmed
        self._noise = 0

    # -- helpers for tests
    def fund(self, pubkey_b58, lamports=1_000_000_000):
        self.balances[pubkey_b58] = lamports

    def inject(self, tx_bytes):
        parsed = self._parse_tx(tx_bytes)
        self.txs[parsed["signature"]] = parsed
        self.order.append(parsed["signature"])
        return parsed["signature"]

    def inject_noise(self, address, count):
        """Txs mentioning ``address`` (not as signer, no memo):
        pagination filler for audit A3. Fetch must page past
        them; none is an anchor."""
        other = b58encode(b"\x05" * 32)
        for _ in range(count):
            self._noise += 1
            sig = b58encode(
                self._noise.to_bytes(8, "big") + b"\x06" * 56)
            self.slot += 1
            self.txs[sig] = {
                "signature": sig, "signatures": [sig],
                "message": {
                    "header": {"numRequiredSignatures": 1,
                               "numReadonlySignedAccounts": 0,
                               "numReadonlyUnsignedAccounts": 1},
                    "accountKeys": [other, address,
                                    MEMO_PROGRAM_ID],
                    "recentBlockhash": b58encode(BLOCKHASH),
                    "instructions": []},
                "slot": self.slot, "blockTime": 1_700_000_000}
            self.order.append(sig)

    def _parse_tx(self, tx_bytes):
        count, off = _read_shortvec(tx_bytes, 0)
        signatures = []
        for _ in range(count):
            signatures.append(b58encode(tx_bytes[off:off + 64]))
            off += 64
        message = tx_bytes[off:]
        header = {"numRequiredSignatures": message[0],
                  "numReadonlySignedAccounts": message[1],
                  "numReadonlyUnsignedAccounts": message[2]}
        nkeys, off2 = _read_shortvec(message, 3)
        keys = []
        for _ in range(nkeys):
            keys.append(b58encode(message[off2:off2 + 32]))
            off2 += 32
        blockhash = b58encode(message[off2:off2 + 32])
        off2 += 32
        ninstr, off2 = _read_shortvec(message, off2)
        instructions = []
        for _ in range(ninstr):
            program_index = message[off2]
            off2 += 1
            nacc, off2 = _read_shortvec(message, off2)
            accounts = list(message[off2:off2 + nacc])
            off2 += nacc
            ndata, off2 = _read_shortvec(message, off2)
            data = message[off2:off2 + ndata]
            off2 += ndata
            instructions.append({
                "programIdIndex": program_index,
                "accounts": accounts,
                "data": b58encode(data) if data else ""})
        self.slot += 1
        return {"signature": signatures[0],
                "signatures": signatures,
                "message": {"header": header, "accountKeys": keys,
                            "recentBlockhash": blockhash,
                            "instructions": instructions},
                "slot": self.slot, "blockTime": 1_700_000_000}

    # -- transport callable
    def __call__(self, url, payload):
        method, params = payload["method"], payload["params"]
        result = self._dispatch(method, params)
        if isinstance(result, dict) and result.get("__error__"):
            return {"jsonrpc": "2.0", "id": payload["id"],
                    "error": {"code": -32000,
                              "message": result["__error__"]}}
        return {"jsonrpc": "2.0", "id": payload["id"],
                "result": result}

    def _dispatch(self, method, params):
        if method == "getGenesisHash":
            return self.genesis_hash
        if method == "getBlockHeight":
            return self.block_height
        if method == "getSignatureStatuses":
            out = []
            for sig in params[0]:
                if self.confirm_mode == "never" \
                        or sig in self.dropped \
                        or sig not in self.txs:
                    out.append(None)
                elif self.confirm_mode == "processed":
                    out.append({"slot": self.txs[sig]["slot"],
                                "confirmations": None, "err": None,
                                "confirmationStatus": "processed"})
                elif self.confirm_mode == "failed":
                    out.append({"slot": self.txs[sig]["slot"],
                                "confirmations": None,
                                "err": {"InstructionError": [0, "x"]},
                                "confirmationStatus": "confirmed"})
                else:
                    out.append({"slot": self.txs[sig]["slot"],
                                "confirmations": None, "err": None,
                                "confirmationStatus": "confirmed"})
            return {"context": {"slot": self.slot}, "value": out}
        if method == "getBalance":
            return {"context": {"slot": self.slot},
                    "value": self.balances.get(params[0], 0)}
        if method == "getLatestBlockhash":
            self._bh_counter += 1
            return {"context": {"slot": self.slot},
                    "value": {"blockhash": b58encode(
                                  bytes([self._bh_counter]) * 32),
                              "lastValidBlockHeight":
                                  self.last_valid_block_height}}
        if method == "requestAirdrop":
            if self.airdrop_error:
                return {"__error__": self.airdrop_error}
            self.balances[params[0]] = \
                self.balances.get(params[0], 0) + params[1]
            return b58encode(b"\x07" * 64)
        if method == "sendTransaction":
            self.sent += 1
            tx_bytes = base64.b64decode(params[0])
            sig = self.inject(tx_bytes)
            if self.confirm_mode == "never":
                self.dropped.add(sig)
            elif self.confirm_mode == "processed":
                self.unconfirmed.add(sig)
            fee_payer = self.txs[sig]["message"]["accountKeys"][0]
            self.balances[fee_payer] = \
                self.balances.get(fee_payer, 0) - 5000
            return sig
        if method == "getSignaturesForAddress":
            address, opts = params[0], params[1]
            entries = []
            before = opts.get("before")
            started = before is None
            for sig in reversed(self.order):
                if not started:
                    if sig == before:
                        started = True
                    continue
                if sig in self.dropped or (
                        sig in self.unconfirmed
                        and self.confirm_mode != "confirmed"):
                    continue
                tx = self.txs[sig]
                if address not in tx["message"]["accountKeys"]:
                    continue
                memo = None
                for instr in tx["message"]["instructions"]:
                    keys = tx["message"]["accountKeys"]
                    if keys[instr["programIdIndex"]] \
                            == MEMO_PROGRAM_ID and instr["data"]:
                        text = b58decode(
                            instr["data"]).decode("utf-8", "replace")
                        memo = f"[{len(text)}] {text}"
                if sig in self.memo_hint_override:
                    memo = self.memo_hint_override[sig]
                entries.append({
                    "signature": sig, "slot": tx["slot"],
                    "err": self.err_listing_override.get(sig),
                    "memo": memo,
                    "blockTime": tx["blockTime"],
                    "confirmationStatus": "confirmed"})
                if len(entries) >= opts.get("limit", 1000):
                    break
            return entries
        if method == "getTransaction":
            if params[0] in self.dropped or (
                    params[0] in self.unconfirmed
                    and self.confirm_mode != "confirmed"):
                return None
            tx = self.txs.get(params[0])
            if tx is None:
                return None
            return {"slot": tx["slot"],
                    "blockTime": tx["blockTime"],
                    "meta": {"err": None, "fee": 5000},
                    "transaction": {
                        "signatures": tx["signatures"],
                        "message": tx["message"]}}
        return {"__error__": f"unknown method {method}"}


@pytest.fixture()
def chain():
    return FakeChain()


@pytest.fixture()
def anchor_key(chain):
    keypair = KeyPair.generate()
    chain.fund(b58encode(keypair.public_key))
    return keypair


def provider(chain, keypair=None, **kw):
    kw.setdefault("sleep", lambda _s: None)
    # M2: publish without a derivable pending path is refused
    # by default; the suite's in-memory keys opt in explicitly
    # except in the M2 tests that construct providers raw.
    if "pending_state_path" not in kw \
            and "pending_state_dir" not in kw:
        kw.setdefault("accept_no_reconciliation", True)
    return SolanaAnchorProvider(keypair, transport=chain, **kw)


# ------------------------------------------------------------- base58
def test_b58_vectors():
    assert b58encode(b"") == ""
    assert b58encode(b"\x00\x00") == "11"
    assert b58encode(b"hello world") == "StV1DL6CwTryKyV"
    assert b58decode("StV1DL6CwTryKyV") == b"hello world"
    assert b58decode("11") == b"\x00\x00"
    program = b58decode(MEMO_PROGRAM_ID)
    assert len(program) == 32
    assert b58encode(program) == MEMO_PROGRAM_ID
    with pytest.raises(ValueError):
        b58decode("0OIl")  # not in alphabet
    with pytest.raises(ValueError):
        b58decode("")


# --------------------------------------------------------- memo payload
def test_memo_payload_roundtrip_and_strictness(checkpoint):
    cp, _, signer = checkpoint
    payload = anchor_payload(cp, DEVNET_GENESIS_HASH)
    assert payload == {
        "format": "super-zyel/anchor v2", "seq": 1,
        "checkpoint_hash": cp["hash"],
        "signer_fingerprint": signer.fingerprint,
        "genesis_hash": DEVNET_GENESIS_HASH}
    memo = anchor_memo(cp, DEVNET_GENESIS_HASH)
    assert parse_anchor_memo(memo) == payload
    # Nothing but hash/metadata on-chain: no store content.
    assert "receipts" not in memo and "claim" not in memo
    # Legacy v1 (no cluster binding) still parses, labelled by
    # callers; v1 with a genesis field / v2 without one do not.
    legacy = {"format": LEGACY_ANCHOR_FORMAT, "seq": 1,
              "checkpoint_hash": cp["hash"],
              "signer_fingerprint": signer.fingerprint}
    assert parse_anchor_memo(canonical(legacy)) == legacy
    assert parse_anchor_memo(canonical(
        {**legacy, "genesis_hash": DEVNET_GENESIS_HASH})) is None
    no_genesis = {k: v for k, v in payload.items()
                  if k != "genesis_hash"}
    assert parse_anchor_memo(canonical(no_genesis)) is None
    assert parse_anchor_memo(canonical(
        {**payload, "genesis_hash": "not-base58!!"})) is None
    # Non-canonical spacing, extra fields, wrong format, bool
    # seq: all not anchors.
    assert parse_anchor_memo(memo.replace(":", ": ")) is None
    assert parse_anchor_memo(canonical(
        {**payload, "extra": 1})) is None
    assert parse_anchor_memo(canonical(
        {**payload, "format": "super-zyel/anchor v3"})) is None
    assert parse_anchor_memo(canonical(
        {**payload, "seq": True})) is None
    assert parse_anchor_memo("hello") is None
    assert parse_anchor_memo(None) is None
    with pytest.raises(SolanaAnchorError):
        anchor_payload(cp, "bogus")


# ---------------------------------------------------- tx serialization
def test_memo_transaction_serialization_and_signature(checkpoint):
    cp, _, _ = checkpoint
    keypair = KeyPair.generate()
    memo = anchor_memo(cp, DEVNET_GENESIS_HASH)
    message = build_memo_message(
        keypair.public_key, BLOCKHASH, memo)
    assert message[0:3] == bytes([1, 0, 1])       # header
    assert message[3] == 2                        # 2 account keys
    assert message[4:36] == keypair.public_key
    assert message[36:68] == b58decode(MEMO_PROGRAM_ID)
    assert message[68:100] == BLOCKHASH
    tx = build_signed_memo_transaction(keypair, BLOCKHASH, memo)
    assert tx[0] == 1                             # 1 signature
    from evidence_runtime.identity import ed25519_verify
    assert ed25519_verify(keypair.public_key, message, tx[1:65])
    assert tx[65:] == message
    with pytest.raises(ValueError):
        build_memo_message(keypair.public_key, BLOCKHASH, "")


# ------------------------------------------------------- safety rails
def test_mainnet_refused_without_double_acknowledgement(chain,
                                                         monkeypatch):
    # A1: identity comes from the endpoint genesis hash, so a
    # mainnet genesis is refused whatever the URL says -- here
    # the URL is the devnet default and still refused.
    chain.genesis_hash = MAINNET_GENESIS_HASH
    keypair = KeyPair.generate()
    monkeypatch.delenv("SUPER_ZYEL_ALLOW_MAINNET", raising=False)
    for kw in ({}, {"allow_mainnet": True}):
        prov = provider(chain, keypair, **kw)
        assert prov.cluster == "unidentified"  # URL labels nothing
        with pytest.raises(SolanaAnchorError, match="mainnet"):
            prov.identify_cluster()
    monkeypatch.setenv("SUPER_ZYEL_ALLOW_MAINNET", "1")
    with pytest.raises(SolanaAnchorError, match="mainnet"):
        provider(chain, keypair).identify_cluster()
    ok = provider(chain, keypair, allow_mainnet=True)
    assert ok.identify_cluster() == "mainnet-beta"
    assert ok.cluster_source == "genesis-hash"
    with pytest.raises(SolanaAnchorError, match="airdrop"):
        ok.request_airdrop()


def test_cluster_identity_never_from_url(chain, anchor_key,
                                         checkpoint):
    cp, _, _ = checkpoint
    # Generic endpoint + userinfo trick (audit A1 triggers):
    # genesis says devnet, so devnet it is -- the URL substring
    # neither grants nor blocks anything.
    for url in ("https://rpc.ankr.com/solana",
                "https://api.devnet.solana.com@rpc.ankr.com/solana",
                "https://solana-rpc.publicnode.com",
                MAINNET_RPC):
        prov = provider(chain, anchor_key, rpc_url=url)
        assert prov.cluster == "unidentified"
        assert prov.identify_cluster() == "devnet"
        assert prov.cluster_source == "genesis-hash"
    # Declared cluster contradicting a recognised genesis:
    # refused, never mislabelled.
    prov = provider(chain, anchor_key, declared_cluster="testnet")
    with pytest.raises(SolanaAnchorError, match="contradicts"):
        prov.identify_cluster()
    # Endpoint switching genesis mid-session: fetch re-asks and
    # refuses rather than crediting across the switch.
    prov = provider(chain, anchor_key)
    assert prov.identify_cluster() == "devnet"
    chain.genesis_hash = MAINNET_GENESIS_HASH
    with pytest.raises(SolanaAnchorError, match="changed"):
        prov.fetch_record(1)


def test_unknown_genesis_publish_refused_unless_declared(
        chain, anchor_key, checkpoint):
    cp, _, _ = checkpoint
    chain.genesis_hash = b58encode(b"\x09" * 32)  # custom chain
    prov = provider(chain, anchor_key,
                    rpc_url="https://rpc.example.com/devnet")
    assert prov.identify_cluster() == "custom-unidentified"
    with pytest.raises(SolanaAnchorError, match="unidentified"):
        prov.publish_record(cp)
    assert chain.sent == 0  # refused before any fee
    # Explicit operator declaration: publish proceeds, recorded
    # declared-not-verified in the record, never upgraded.
    declared = provider(chain, anchor_key,
                        declared_cluster="devnet")
    record = declared.publish_record(cp)
    assert record["status"] == "anchored"
    assert record["cluster"] == "devnet"
    assert record["cluster_source"] == "declared-not-verified"
    assert record["genesis_hash"] == chain.genesis_hash
    fetched = declared.fetch_record(1)
    assert fetched["cluster_source"] == "declared-not-verified"


def test_provider_requires_pinned_pubkey(chain):
    with pytest.raises(ValueError, match="anchoring pubkey"):
        SolanaAnchorProvider(transport=chain)
    keypair = KeyPair.generate()
    with pytest.raises(ValueError, match="does not match"):
        SolanaAnchorProvider(
            keypair, anchoring_pubkey=b58encode(b"\x01" * 32),
            transport=chain)
    fetch_only = SolanaAnchorProvider(
        anchoring_pubkey=b58encode(keypair.public_key),
        transport=chain)
    assert fetch_only.cluster == "unidentified"
    assert fetch_only.identify_cluster() == "devnet"
    assert fetch_only.rpc_url == DEVNET_RPC


# ------------------------------------------------------- publish/fetch
def test_publish_fetch_roundtrip_idempotent_conflict(
        chain, anchor_key, checkpoint):
    cp, _, signer = checkpoint
    prov = provider(chain, anchor_key)
    assert prov.fetch(1) is None
    record = prov.publish_record(cp)
    assert record["checkpoint_hash"] == cp["hash"]
    assert record["cluster"] == "devnet"
    assert record["already_anchored"] is False
    assert chain.sent == 1
    fetched = prov.fetch_record(1)
    assert fetched["checkpoint_hash"] == cp["hash"]
    assert fetched["signer_fingerprint"] == signer.fingerprint
    assert fetched["tx_signature"] == record["tx_signature"]
    assert fetched["slot"] is not None
    assert prov.fetch(1) == cp["hash"]
    assert prov.publish(cp) == cp["hash"]       # idempotent
    assert chain.sent == 1                       # no second fee
    # Conflicting checkpoint for same seq refused pre-flight.
    other = dict(cp)
    other["hash"] = "f" * 64
    # shape validation recomputes hash, so build a real other cp
    registry_cp = _other_checkpoint(cp, signer)
    with pytest.raises(SolanaAnchorError, match="conflicting"):
        prov.publish_record(registry_cp)
    assert chain.sent == 1


def _other_checkpoint(cp, signer):
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as tmp:
        registry = IdentityRegistry(Path(tmp) / "ids.jsonl")
        registry.register("operator", signer, role="human",
                          scopes=["checkpoint_sign"], timestamp=NOW,
                          genesis=True)
        stores = {"receipts": records("receipts", ["different"]),
                  "memory": records("memory", ["x"])}
        return create_checkpoint(
            stores, seq=1, signer_keypair=signer,
            signer_id="operator", identity_registry=registry,
            expected_genesis_fingerprint=signer.fingerprint,
            created_at=NOW)


def test_unfunded_publish_fails_clearly(chain, checkpoint):
    cp, _, _ = checkpoint
    broke = KeyPair.generate()  # balance 0 in fake chain
    prov = provider(chain, broke)
    with pytest.raises(SolanaAnchorError, match="unfunded|holds 0"):
        prov.publish_record(cp)
    assert chain.sent == 0


def test_airdrop_devnet_and_rate_limit_honesty(chain, anchor_key):
    broke = KeyPair.generate()
    prov = provider(chain, broke)
    sig = prov.request_airdrop()
    assert len(b58decode(sig)) == 64
    assert prov.balance_lamports() >= 1_000_000_000
    chain.airdrop_error = "airdrop request failed: rate limited"
    with pytest.raises(SolanaAnchorError, match="rate limited"):
        prov.request_airdrop()


def test_wrong_signer_memo_ignored(chain, anchor_key, checkpoint):
    cp, _, _ = checkpoint
    impostor = KeyPair.generate()
    chain.fund(b58encode(impostor.public_key))
    # Impostor memos our exact payload from their own key.
    provider(chain, impostor).publish_record(cp)
    pinned = provider(
        chain, anchoring_pubkey=b58encode(anchor_key.public_key))
    assert pinned.fetch_record(1) is None  # not our anchor
    # The real anchoring key publishes; now it counts.
    provider(chain, anchor_key).publish_record(cp)
    assert pinned.fetch(1) == cp["hash"]


def test_wrong_program_memo_ignored(chain, anchor_key, checkpoint):
    cp, _, _ = checkpoint
    # Hand-build a tx signed by the anchoring key whose
    # instruction targets a different program with anchor data.
    memo = anchor_memo(cp, DEVNET_GENESIS_HASH)
    other_program = b"\x02" * 32
    from evidence_runtime.solana_anchor import _shortvec
    memo_bytes = memo.encode()
    message = (bytes([1, 0, 1]) + _shortvec(2)
               + anchor_key.public_key + other_program + BLOCKHASH
               + _shortvec(1) + bytes([1]) + _shortvec(1)
               + bytes([0]) + _shortvec(len(memo_bytes))
               + memo_bytes)
    tx = bytes([1]) + anchor_key.sign(message) + message
    chain.inject(tx)
    prov = provider(chain, anchor_key)
    assert prov.fetch_record(1) is None


def test_forged_rpc_anchor_signature_rejected(
        chain, anchor_key, checkpoint):
    cp, _, _ = checkpoint
    prov = provider(chain, anchor_key)
    prov.publish_record(cp)
    # Corrupt the stored signature: RPC now describes an anchor
    # the anchoring key never signed.
    sig = next(iter(chain.txs))
    chain.txs[sig]["signatures"][0] = b58encode(b"\x09" * 64)
    with pytest.raises(SolanaAnchorError, match="does not verify"):
        prov.fetch_record(1)


def test_malformed_rpc_fails_closed(anchor_key):
    def bad_id(url, payload):
        return {"jsonrpc": "2.0", "id": 999, "result": {}}

    def rpc_error(url, payload):
        return {"jsonrpc": "2.0", "id": payload["id"],
                "error": {"code": -1, "message": "boom"}}

    def bad_balance(url, payload):
        return {"jsonrpc": "2.0", "id": payload["id"],
                "result": {"value": "lots"}}

    def bad_list(url, payload):
        return {"jsonrpc": "2.0", "id": payload["id"],
                "result": {"not": "a list"}}

    for transport, method in (
            (bad_id, "balance"), (rpc_error, "balance"),
            (bad_balance, "balance"), (bad_list, "fetch")):
        prov = SolanaAnchorProvider(anchor_key,
                                    transport=transport)
        with pytest.raises(SolanaAnchorError):
            if method == "balance":
                prov.balance_lamports()
            else:
                prov.fetch_record(1)


def test_conflicting_onchain_anchors_fail_closed(
        chain, anchor_key, checkpoint):
    cp, _, signer = checkpoint
    prov = provider(chain, anchor_key)
    prov.publish_record(cp)
    # Second, different anchor for seq 1 from the same key
    # (injected directly, bypassing publish's conflict check).
    other = _other_checkpoint(cp, signer)
    tx = build_signed_memo_transaction(
        anchor_key, BLOCKHASH, anchor_memo(other, DEVNET_GENESIS_HASH))
    chain.inject(tx)
    with pytest.raises(SolanaAnchorError, match="conflicting"):
        prov.fetch_record(1)


# ---------------------------------------------- verify_bundle wiring
def test_verify_bundle_against_onchain_anchor(
        chain, anchor_key, checkpoint):
    cp, stores, signer = checkpoint
    bundle = build_bundle(cp, stores)
    prov = provider(chain, anchor_key)
    pubkey = prov.anchoring_pubkey_b58
    # Anchor expected but absent: FAIL, never PASS/PASS-UNANCHORED.
    result = verify_bundle(
        bundle, require_signed=True, anchor_provider=prov,
        expected_anchoring_pubkey=pubkey)
    assert result["status"] == "FAIL"
    prov.publish_record(cp)
    # Matching anchor is itself a trust anchor (no fingerprint
    # pin needed): plain PASS.
    result = verify_bundle(
        bundle, require_signed=True, anchor_provider=prov,
        expected_anchoring_pubkey=pubkey)
    assert result["status"] == "PASS", result["checks"]
    assert result["anchored"] is True
    # Wrong pinned pubkey: FAIL.
    result = verify_bundle(
        bundle, require_signed=True, anchor_provider=prov,
        expected_anchoring_pubkey=b58encode(b"\x03" * 32))
    assert result["status"] == "FAIL"
    # Expected pubkey without provider: FAIL (check cannot run).
    result = verify_bundle(
        bundle, require_signed=True,
        expected_anchoring_pubkey=pubkey)
    assert result["status"] == "FAIL"
    # Replaced checkpoint (validly signed, same seq): FAIL.
    other = _other_checkpoint(cp, signer)
    other_stores = {"receipts": records("receipts", ["different"]),
                    "memory": records("memory", ["x"])}
    result = verify_bundle(
        build_bundle(other, other_stores), require_signed=True,
        anchor_provider=prov, expected_anchoring_pubkey=pubkey)
    assert result["status"] == "FAIL"




# ------------------------------------------- audit c1bbc1f A2-A8
def test_publish_unconfirmed_labelled_and_reconciled(
        chain, anchor_key, checkpoint):
    # A2: submitted != anchored. Status never confirms and
    # blockhash validity has not expired: record is labelled
    # submitted-unconfirmed, publish() refuses success, and a
    # republish reconciles without a second fee.
    cp, _, _ = checkpoint
    chain.confirm_mode = "processed"
    prov = provider(chain, anchor_key, confirm_attempts=2)
    record = prov.publish_record(cp)
    assert record["status"] == "submitted-unconfirmed"
    assert record["slot"] is None
    assert chain.sent == 1
    with pytest.raises(SolanaAnchorError, match="unconfirmed"):
        prov.publish(cp)
    assert chain.sent == 1  # reconciled, no second fee
    # Once it confirms, republish reports anchored, still 1 fee.
    chain.confirm_mode = "confirmed"
    record = prov.publish_record(cp)
    assert record["status"] == "anchored"
    assert record["slot"] is not None
    assert chain.sent == 1


def test_publish_expired_unconfirmed_resubmits_once(
        chain, anchor_key, checkpoint):
    # A2 sibling: validity expired while unconfirmed -> the
    # submission can no longer land; republish reconciles
    # (status + height) and only then pays again.
    cp, _, _ = checkpoint
    chain.confirm_mode = "never"
    chain.last_valid_block_height = 1000
    chain.block_height = 1001  # already past validity
    prov = provider(chain, anchor_key, confirm_attempts=2)
    record = prov.publish_record(cp)
    assert record["status"] == "submitted-unconfirmed"
    assert chain.sent == 1
    chain.confirm_mode = "confirmed"
    chain.last_valid_block_height = 9999
    record = prov.publish_record(cp)
    assert record["status"] == "anchored"
    assert chain.sent == 2  # exactly one resubmission


def test_publish_failed_tx_raises(chain, anchor_key, checkpoint):
    cp, _, _ = checkpoint
    chain.confirm_mode = "failed"
    prov = provider(chain, anchor_key, confirm_attempts=2)
    with pytest.raises(SolanaAnchorError, match="failed"):
        prov.publish_record(cp)


def test_fetch_paginates_past_1000_signatures(
        chain, anchor_key, checkpoint):
    # A3: anchor older than one page is still found, and the
    # conflict check sees it too.
    cp, _, signer = checkpoint
    prov = provider(chain, anchor_key)
    prov.publish_record(cp)
    chain.inject_noise(prov.anchoring_pubkey_b58, 1001)
    fetched = prov.fetch_record(1)
    assert fetched["checkpoint_hash"] == cp["hash"]
    other = _other_checkpoint(cp, signer)
    with pytest.raises(SolanaAnchorError, match="conflicting"):
        prov.publish_record(other)
    assert chain.sent == 1
    # Idempotence also survives paging.
    assert prov.publish(cp) == cp["hash"]
    assert chain.sent == 1


def test_fetch_search_incomplete_is_explicit(
        chain, anchor_key, checkpoint):
    # A3: bounded search that cannot exhaust history raises
    # search-incomplete, never silent None-as-absent; publish
    # refuses before spending a fee.
    cp, _, _ = checkpoint
    prov = provider(chain, anchor_key)
    chain.inject_noise(prov.anchoring_pubkey_b58, 10)
    with pytest.raises(SolanaAnchorSearchIncomplete,
                       match="incomplete"):
        prov.fetch_record(1, search_limit=3,
                          max_search_signatures=5)
    bounded = provider(chain, anchor_key, max_search_signatures=5)
    with pytest.raises(SolanaAnchorSearchIncomplete):
        bounded.publish_record(cp)
    assert chain.sent == 0


def test_verify_bundle_unpinned_provider_no_credit(
        chain, anchor_key, checkpoint, tmp_path):
    # A4: local file and duck-typed providers, and even a real
    # Solana provider, earn no anchored credit without a pin.
    cp, stores, signer = checkpoint
    bundle = build_bundle(cp, stores)
    local = LocalFileAnchorProvider(tmp_path / "anchors.jsonl")
    local.publish(cp)
    result = verify_bundle(bundle, require_signed=True,
                           anchor_provider=local)
    assert result["status"] == "PASS-UNANCHORED"
    assert result["anchored"] is False
    details = " ".join(c["detail"] for c in result["checks"])
    assert "local file is not external publication" in details
    assert "on-chain anchor matches" not in details

    class Duck:
        anchoring_pubkey_b58 = "DuckPubkey111111111111111111111111111"

        def fetch_record(self, seq):
            return {"seq": seq, "checkpoint_hash": cp["hash"],
                    "signer_fingerprint": signer.fingerprint,
                    "anchoring_pubkey": self.anchoring_pubkey_b58,
                    "cluster": None, "tx_signature": None,
                    "slot": None}

    result = verify_bundle(bundle, require_signed=True,
                           anchor_provider=Duck())
    assert result["status"] == "PASS-UNANCHORED"
    assert result["anchored"] is False
    # Pinned but provider does not declare external
    # publication: FAIL, never on-chain wording.
    result = verify_bundle(
        bundle, require_signed=True, anchor_provider=Duck(),
        expected_anchoring_pubkey=Duck.anchoring_pubkey_b58)
    assert result["status"] == "FAIL"
    # Real Solana provider without pin: also no credit.
    prov = provider(chain, anchor_key)
    prov.publish_record(cp)
    result = verify_bundle(bundle, require_signed=True,
                           anchor_provider=prov)
    assert result["status"] == "PASS-UNANCHORED"
    assert result["anchored"] is False


def test_legacy_v1_anchor_fetchable_and_idempotent(
        chain, anchor_key, checkpoint):
    # A5: the existing devnet seq-1 v1 memo shape still
    # fetches, labelled legacy-unbound, and publish does not
    # pay for a v2 replacement.
    cp, stores, signer = checkpoint
    legacy_memo = canonical({
        "format": LEGACY_ANCHOR_FORMAT, "seq": 1,
        "checkpoint_hash": cp["hash"],
        "signer_fingerprint": signer.fingerprint})
    chain.inject(build_signed_memo_transaction(
        anchor_key, BLOCKHASH, legacy_memo))
    prov = provider(chain, anchor_key)
    fetched = prov.fetch_record(1)
    assert fetched["checkpoint_hash"] == cp["hash"]
    assert fetched["cluster_binding"] == "legacy-unbound"
    assert fetched["anchor_format"] == LEGACY_ANCHOR_FORMAT
    record = prov.publish_record(cp)
    assert record["already_anchored"] is True
    assert record["cluster_binding"] == "legacy-unbound"
    assert chain.sent == 0
    # Bundle verify credits it with the legacy label stated.
    result = verify_bundle(
        build_bundle(cp, stores), require_signed=True,
        anchor_provider=prov,
        expected_anchoring_pubkey=prov.anchoring_pubkey_b58)
    assert result["status"] == "PASS", result["checks"]
    details = " ".join(c["detail"] for c in result["checks"])
    assert "legacy v1 memo" in details


def test_v2_anchor_bound_to_other_cluster_not_credited(
        chain, anchor_key, checkpoint):
    # A5: a v2 memo bound to mainnet genesis, signed by the
    # anchoring key, is not an anchor on devnet.
    cp, _, _ = checkpoint
    chain.inject(build_signed_memo_transaction(
        anchor_key, BLOCKHASH,
        anchor_memo(cp, MAINNET_GENESIS_HASH)))
    prov = provider(chain, anchor_key)
    assert prov.fetch_record(1) is None


def _two_memo_tx(keypair, memos):
    from evidence_runtime.solana_anchor import _shortvec
    instructions = b""
    for memo in memos:
        data = memo.encode()
        instructions += (bytes([1]) + _shortvec(1) + bytes([0])
                         + _shortvec(len(data)) + data)
    message = (bytes([1, 0, 1]) + _shortvec(2)
               + keypair.public_key + b58decode(MEMO_PROGRAM_ID)
               + BLOCKHASH + _shortvec(len(memos)) + instructions)
    return bytes([1]) + keypair.sign(message) + message


def test_intra_tx_conflicting_memos_fail(chain, anchor_key,
                                         checkpoint):
    # A6: two conflicting anchor memos in one tx fail closed,
    # never first-wins. Identical duplicates are one anchor.
    cp, _, signer = checkpoint
    other = _other_checkpoint(cp, signer)
    chain.inject(_two_memo_tx(anchor_key, [
        anchor_memo(cp, DEVNET_GENESIS_HASH),
        anchor_memo(other, DEVNET_GENESIS_HASH)]))
    prov = provider(chain, anchor_key)
    with pytest.raises(SolanaAnchorError, match="conflicting"):
        prov.fetch_record(1)


def test_intra_tx_identical_memos_one_anchor(chain, anchor_key,
                                             checkpoint):
    cp, _, _ = checkpoint
    memo = anchor_memo(cp, DEVNET_GENESIS_HASH)
    chain.inject(_two_memo_tx(anchor_key, [memo, memo]))
    prov = provider(chain, anchor_key)
    assert prov.fetch(1) == cp["hash"]


def test_lying_listing_hint_cannot_hide_anchor(
        chain, anchor_key, checkpoint):
    # A7: memo hint and err in the signature listing are
    # RPC-asserted; neither may hide a real anchor.
    cp, _, _ = checkpoint
    prov = provider(chain, anchor_key)
    record = prov.publish_record(cp)
    sig = record["tx_signature"]
    chain.memo_hint_override[sig] = "[5] hello"
    chain.err_listing_override[sig] = {"InstructionError": [0, "x"]}
    assert prov.fetch(1) == cp["hash"]


def test_malformed_rpc_uniform_error_type(chain, anchor_key,
                                          checkpoint):
    # A8: every malformed-RPC path raises SolanaAnchorError.
    cp, _, _ = checkpoint

    def wrap(fn):
        def transport(url, payload):
            if payload["method"] == "getGenesisHash":
                return {"jsonrpc": "2.0", "id": payload["id"],
                        "result": DEVNET_GENESIS_HASH}
            return fn(url, payload)
        return transport

    cases = [
        # transport raising raw errors
        lambda url, payload: (_ for _ in ()).throw(
            ValueError("raw boom")),
        # genesis malformed
        lambda url, payload: {"jsonrpc": "2.0",
                              "id": payload["id"],
                              "result": {"not": "a hash"}},
        # signature listing entry malformed
        wrap(lambda url, payload: {"jsonrpc": "2.0",
                                   "id": payload["id"],
                                   "result": [{"signature": 42}]}),
        # getTransaction meta malformed
        wrap(lambda url, payload: {
            "jsonrpc": "2.0", "id": payload["id"],
            "result": ([{"signature": b58encode(b"\x01" * 64),
                         "slot": 1, "err": None, "memo": None}]
                       if payload["method"]
                       == "getSignaturesForAddress" else
                       {"slot": 1, "blockTime": 1, "meta": "x",
                        "transaction": {}})}),
        # getSignatureStatuses malformed (publish path)
        wrap(lambda url, payload: {
            "jsonrpc": "2.0", "id": payload["id"],
            "result": ({"context": {"slot": 1},
                        "value": "lots"}
                       if payload["method"]
                       == "getSignatureStatuses" else
                       chain(url, payload)["result"])}),
    ]
    for transport in cases[:-1]:
        prov = SolanaAnchorProvider(
            anchor_key, transport=transport,
            sleep=lambda _s: None)
        with pytest.raises(SolanaAnchorError):
            prov.fetch_record(1)
    # Publish-path status malformation also uniform.
    prov = SolanaAnchorProvider(
        anchor_key, transport=cases[-1], sleep=lambda _s: None,
        accept_no_reconciliation=True)
    chain.fund(prov.anchoring_pubkey_b58)
    with pytest.raises(SolanaAnchorError):
        prov.publish_record(cp)


# ------------------------------------------------------------------ CLI
def test_anchor_demo_mocked_rpc(chain, anchor_key):
    lines = []
    code = run_anchor_demo(out=lines.append, keypair=anchor_key,
                           transport=chain)
    assert code == 0, lines
    text = "\n".join(lines)
    assert "anchored on devnet" in text
    assert "bundle verify against on-chain anchor: PASS" in text
    assert "replacement caught" in text
    # Idempotent re-run.
    lines.clear()
    assert run_anchor_demo(out=lines.append, keypair=anchor_key,
                           transport=chain) == 0
    assert "already anchored" in "\n".join(lines)


def test_anchor_demo_unfunded_fails_honestly(chain):
    broke = KeyPair.generate()
    lines = []
    code = run_anchor_demo(out=lines.append, keypair=broke,
                           transport=chain)
    assert code == 1
    assert "FAIL" in "\n".join(lines)
    assert "unfunded" in "\n".join(lines)


def test_anchor_demo_scratch_key_airdrop_mocked(chain):
    lines = []
    code = run_anchor_demo(out=lines.append, transport=chain)
    assert code == 0, lines
    assert "scratch keypair" in "\n".join(lines)


def test_anchor_demo_extra_args_usage_error():
    assert main(["anchor-demo", "extra"]) == 2
    assert main(["anchor-demo", "--bogus"]) == 2
    assert main(["verify-bundle", "a.json", "--rpc",
                 "https://api.devnet.solana.com"]) == 2


# ------------------------------------------- audit 269a036 N1/N2/N3/L1
def test_duck_declaring_external_without_evidence_no_credit(
        chain, anchor_key, checkpoint):
    # N1: external_publication is self-declared; a fabricated
    # record (even with explicit anchored status + binding)
    # earns no anchored credit without verifiable evidence.
    cp, stores, signer = checkpoint
    bundle = build_bundle(cp, stores)
    pubkey = b58encode(anchor_key.public_key)

    class Duck:
        anchor_kind = "solana-onchain"
        external_publication = True
        anchoring_pubkey_b58 = pubkey

        def fetch_record(self, seq):
            return {"seq": seq, "checkpoint_hash": cp["hash"],
                    "signer_fingerprint": signer.fingerprint,
                    "anchoring_pubkey": pubkey,
                    "status": "anchored",
                    "cluster_binding": "genesis-bound",
                    "genesis_hash": DEVNET_GENESIS_HASH,
                    "cluster": "devnet",
                    "tx_signature": "FAKE", "slot": 123}

    result = verify_bundle(
        bundle, require_signed=True, anchor_provider=Duck(),
        expected_anchoring_pubkey=pubkey)
    assert result["status"] == "PASS-UNANCHORED", result["checks"]
    assert result["anchored"] is False
    details = " ".join(c["detail"] for c in result["checks"])
    assert "on-chain anchor matches" not in details
    assert "no anchored credit" in details


def test_duck_with_verifiable_evidence_signed_memo_only(
        chain, anchor_key, checkpoint):
    # M1: evidence proves a signature, not inclusion. Even
    # genuine fetch evidence via an unrecognised provider
    # earns PASS-SIGNED-MEMO only, never anchored PASS.
    cp, stores, signer = checkpoint
    prov = provider(chain, anchor_key)
    prov.publish_record(cp)
    real = prov.fetch_record(1)
    assert real["evidence"]["memo"] == anchor_memo(
        cp, DEVNET_GENESIS_HASH)

    class Duck:
        anchor_kind = "solana-onchain"
        external_publication = True
        anchoring_pubkey_b58 = prov.anchoring_pubkey_b58

        def fetch_record(self, seq):
            return dict(real)

    result = verify_bundle(
        build_bundle(cp, stores), require_signed=True,
        anchor_provider=Duck(),
        expected_anchoring_pubkey=prov.anchoring_pubkey_b58)
    assert result["status"] == "PASS-SIGNED-MEMO", result["checks"]
    assert result["anchored"] is False
    assert result["signed_memo"] is True
    from evidence_runtime.checkpoint import verify_exit_code
    assert verify_exit_code(result) == 3
    details = " ".join(c["detail"] for c in result["checks"])
    assert "NOT on-chain inclusion" in details
    assert "on-chain anchor matches" not in details
    # Tampered evidence: signature swapped -> no credit.
    forged = dict(real)
    forged["evidence"] = {
        **real["evidence"],
        "signature_b58": b58encode(b"\x09" * 64)}
    forged["tx_signature"] = forged["evidence"]["signature_b58"]

    class ForgedDuck(Duck):
        def fetch_record(self, seq):
            return dict(forged)

    result = verify_bundle(
        build_bundle(cp, stores), require_signed=True,
        anchor_provider=ForgedDuck(),
        expected_anchoring_pubkey=prov.anchoring_pubkey_b58)
    assert result["status"] == "PASS-UNANCHORED"
    assert result["anchored"] is False


def test_recognised_provider_record_missing_status_or_binding_fails(
        chain, anchor_key, checkpoint):
    # N1 siblings: no default-anchored, no absent binding.
    cp, stores, signer = checkpoint
    prov = provider(chain, anchor_key)
    prov.publish_record(cp)
    real = prov.fetch_record(1)
    for drop in ("status", "cluster_binding"):
        broken = {k: v for k, v in real.items() if k != drop}
        prov.fetch_record = lambda seq, b=broken: dict(b)
        result = verify_bundle(
            build_bundle(cp, stores), require_signed=True,
            anchor_provider=prov,
            expected_anchoring_pubkey=prov.anchoring_pubkey_b58)
        assert result["status"] == "FAIL", (drop, result["checks"])


def test_pending_persists_across_provider_instances(
        chain, anchor_key, checkpoint, tmp_path):
    # N2: new provider/process reconciles from persisted
    # pending state instead of paying a second fee.
    cp, _, _ = checkpoint
    pending = tmp_path / "anchor-pending.json"
    chain.confirm_mode = "never"
    first = provider(chain, anchor_key, confirm_attempts=2,
                     pending_state_path=pending)
    record = first.publish_record(cp)
    assert record["status"] == "submitted-unconfirmed"
    assert chain.sent == 1
    assert pending.exists()
    assert oct(pending.stat().st_mode)[-3:] == "600"
    # New instance, still unconfirmed: no second send.
    second = provider(chain, anchor_key, confirm_attempts=2,
                      pending_state_path=pending)
    record = second.publish_record(cp)
    assert record["status"] == "submitted-unconfirmed"
    assert chain.sent == 1
    # Confirms: third instance reconciles to anchored, still
    # one fee, pending cleared.
    chain.confirm_mode = "confirmed"
    chain.dropped.clear()
    third = provider(chain, anchor_key, confirm_attempts=2,
                     pending_state_path=pending)
    record = third.publish_record(cp)
    assert record["status"] == "anchored"
    assert chain.sent == 1
    state = json.loads(pending.read_text())
    assert state["entries"] == {}


def test_corrupt_or_symlinked_pending_fails_before_fee(
        chain, anchor_key, checkpoint, tmp_path):
    cp, _, _ = checkpoint
    pending = tmp_path / "anchor-pending.json"
    pending.write_text("{not json")
    prov = provider(chain, anchor_key, pending_state_path=pending)
    with pytest.raises(SolanaAnchorError, match="pending"):
        prov.publish_record(cp)
    assert chain.sent == 0
    pending.unlink()
    target = tmp_path / "elsewhere.json"
    target.write_text("{}")
    pending.symlink_to(target)
    prov = provider(chain, anchor_key, pending_state_path=pending)
    with pytest.raises(SolanaAnchorError, match="symlink"):
        prov.publish_record(cp)
    assert chain.sent == 0


def test_parallel_conflicting_publishes_only_one_anchors(
        chain, anchor_key, checkpoint, tmp_path):
    # N3: barrier-synchronised racers, same key+seq, different
    # hashes: exactly one anchors, the other is refused, one
    # fee total, seq not poisoned.
    cp, stores, signer = checkpoint
    other_stores = {"receipts": records("receipts", ["other"]),
                    "memory": stores["memory"]}
    registry = IdentityRegistry(tmp_path / "ids2.jsonl")
    registry.register("operator", signer, role="human",
                      scopes=["checkpoint_sign"], timestamp=NOW,
                      genesis=True)
    other = create_checkpoint(
        other_stores, seq=1, signer_keypair=signer,
        signer_id="operator", identity_registry=registry,
        expected_genesis_fingerprint=signer.fingerprint,
        created_at=NOW)
    pending = tmp_path / "anchor-pending.json"
    barrier = threading.Barrier(2)
    results, errors = {}, {}

    def run(name, target):
        prov = provider(chain, anchor_key,
                        pending_state_path=pending)
        barrier.wait(timeout=10)
        try:
            results[name] = prov.publish_record(target)
        except Exception as exc:  # noqa: BLE001 - asserted below
            errors[name] = exc

    threads = [threading.Thread(target=run, args=("a", cp)),
               threading.Thread(target=run, args=("b", other))]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert len(results) == 1, (results, errors)
    assert len(errors) == 1
    assert isinstance(next(iter(errors.values())),
                      SolanaAnchorError)
    assert chain.sent == 1
    winner = next(iter(results.values()))
    assert winner["status"] == "anchored"
    fetched = provider(chain, anchor_key).fetch_record(1)
    assert fetched["checkpoint_hash"] == \
        winner["checkpoint_hash"]


def test_publish_lockfile_stale_stolen_fresh_times_out(
        chain, anchor_key, checkpoint, tmp_path):
    cp, _, _ = checkpoint
    pending = tmp_path / "anchor-pending.json"
    lock = tmp_path / "anchor-pending.json.lock"
    lock.write_text("99999 0\n")
    old = time.time() - 3600
    os.utime(lock, (old, old))
    prov = provider(chain, anchor_key, pending_state_path=pending,
                    lock_stale_seconds=60)
    assert prov.publish_record(cp)["status"] == "anchored"
    assert not lock.exists()  # released
    # Fresh lock held by "another process": bounded wait, then
    # refuse before any fee.
    lock.write_text("99999 now\n")
    prov = provider(chain, anchor_key, pending_state_path=pending,
                    lock_timeout_seconds=0.2,
                    lock_stale_seconds=3600)
    with pytest.raises(SolanaAnchorError, match="publish lock"):
        prov.publish_record(cp)
    assert chain.sent == 1


def test_intra_tx_v1_v2_same_anchor_idempotent(
        chain, anchor_key, checkpoint):
    # L1: v1+v2 memos for the same hash/fingerprint in one tx
    # is the migration shape, not a conflict; genesis-bound
    # v2 wins the label. Different hash still fails (A6).
    cp, _, signer = checkpoint
    legacy = canonical({
        "format": LEGACY_ANCHOR_FORMAT, "seq": 1,
        "checkpoint_hash": cp["hash"],
        "signer_fingerprint": signer.fingerprint})
    chain.inject(_two_memo_tx(
        anchor_key, [legacy, anchor_memo(cp, DEVNET_GENESIS_HASH)]))
    prov = provider(chain, anchor_key)
    fetched = prov.fetch_record(1)
    assert fetched["checkpoint_hash"] == cp["hash"]
    assert fetched["cluster_binding"] == "genesis-bound"
    assert fetched["anchor_format"] != LEGACY_ANCHOR_FORMAT


# ------------------------------------------- audit a3d4844 M1/M2/M3
def _duck_record_provider(pubkey, record):
    class Duck:
        anchor_kind = "solana-onchain"
        external_publication = True
        anchoring_pubkey_b58 = pubkey

        def fetch_record(self, seq):
            return dict(record)
    return Duck()


def _signed_memo_record(cp, signer, anchor_key, genesis):
    memo = anchor_memo(cp, genesis)
    tx = build_signed_memo_transaction(anchor_key, BLOCKHASH, memo)
    return {
        "seq": cp["seq"], "checkpoint_hash": cp["hash"],
        "signer_fingerprint": signer.fingerprint,
        "anchoring_pubkey": b58encode(anchor_key.public_key),
        # Asserted fields: must be ignored for credit (M1).
        "status": "anchored", "cluster": "devnet",
        "cluster_binding": "genesis-bound",
        "genesis_hash": DEVNET_GENESIS_HASH,
        "tx_signature": b58encode(tx[1:65]), "slot": 999,
        "evidence": {
            "message_b64": base64.b64encode(tx[65:]).decode(),
            "signature_b58": b58encode(tx[1:65]),
            "memo": memo}}


def test_m1_never_submitted_signed_memo_not_anchored(
        chain, anchor_key, checkpoint):
    # M1 trigger: locally signed, never submitted, mainnet-
    # genesis memo claiming devnet anchored slot 999.
    cp, stores, signer = checkpoint
    pubkey = b58encode(anchor_key.public_key)
    bundle = build_bundle(cp, stores)
    for genesis, kwargs in (
            (MAINNET_GENESIS_HASH,
             {"expected_anchor_cluster": "devnet"}),
            (MAINNET_GENESIS_HASH,
             {"expected_anchor_genesis_hash":
              DEVNET_GENESIS_HASH}),
            (DEVNET_GENESIS_HASH, {})):
        record = _signed_memo_record(
            cp, signer, anchor_key, genesis)
        result = verify_bundle(
            bundle, require_signed=True,
            anchor_provider=_duck_record_provider(pubkey, record),
            expected_anchoring_pubkey=pubkey, **kwargs)
        assert result["anchored"] is False, result["checks"]
        assert result["status"] != "PASS"
        details = " ".join(c["detail"] for c in result["checks"])
        assert "on-chain anchor matches" not in details
        if kwargs:
            # Wrong-genesis memo: not even signed-memo credit
            # for the claimed cluster.
            assert result["status"] == "PASS-UNANCHORED"
            assert result["signed_memo"] is False
        else:
            assert result["status"] == "PASS-SIGNED-MEMO"
            assert result["signed_memo"] is True
    # Matching expected genesis still only signed-memo.
    record = _signed_memo_record(
        cp, signer, anchor_key, DEVNET_GENESIS_HASH)
    result = verify_bundle(
        bundle, require_signed=True,
        anchor_provider=_duck_record_provider(pubkey, record),
        expected_anchoring_pubkey=pubkey,
        expected_anchor_genesis_hash=DEVNET_GENESIS_HASH)
    assert result["status"] == "PASS-SIGNED-MEMO"
    assert result["anchored"] is False


def test_m1_recognised_provider_wrong_expected_cluster_fails(
        chain, anchor_key, checkpoint):
    cp, stores, _ = checkpoint
    prov = provider(chain, anchor_key)
    prov.publish_record(cp)
    bundle = build_bundle(cp, stores)
    for kwargs in (
            {"expected_anchor_cluster": "testnet"},
            {"expected_anchor_genesis_hash":
             MAINNET_GENESIS_HASH},
            {"expected_anchor_cluster": "devnet",
             "expected_anchor_genesis_hash":
             MAINNET_GENESIS_HASH},
            {"expected_anchor_genesis_hash": "bogus!!"}):
        result = verify_bundle(
            bundle, require_signed=True, anchor_provider=prov,
            expected_anchoring_pubkey=prov.anchoring_pubkey_b58,
            **kwargs)
        assert result["status"] == "FAIL", (kwargs,
                                            result["checks"])
        assert result["anchored"] is False
    result = verify_bundle(
        bundle, require_signed=True, anchor_provider=prov,
        expected_anchoring_pubkey=prov.anchoring_pubkey_b58,
        expected_anchor_cluster="devnet",
        expected_anchor_genesis_hash=DEVNET_GENESIS_HASH)
    assert result["status"] == "PASS", result["checks"]


def test_m2_publish_without_pending_path_refused_by_default(
        chain, anchor_key, checkpoint):
    cp, _, _ = checkpoint
    raw = SolanaAnchorProvider(
        anchor_key, transport=chain, sleep=lambda _s: None)
    assert raw.pending_state_path is None
    with pytest.raises(SolanaAnchorError,
                       match="accept_no_reconciliation"):
        raw.publish_record(cp)
    assert chain.sent == 0
    # Explicit opt-in works and is labelled in the record.
    opted = SolanaAnchorProvider(
        anchor_key, transport=chain, sleep=lambda _s: None,
        accept_no_reconciliation=True)
    record = opted.publish_record(cp)
    assert record["status"] == "anchored"
    assert record["reconciliation"] == \
        "none-accepted-no-reconciliation"


def test_m2_pending_path_derived_from_key_file_and_state_dir(
        chain, anchor_key, checkpoint, tmp_path, monkeypatch):
    # S2 (ee34709): key-file derivation is canonical
    # per-pubkey state, NOT beside the key file -- a copied
    # key must share pending state. Env points it at scratch.
    cp, _, signer = checkpoint
    canonical_dir = tmp_path / "canonical-state"
    monkeypatch.setenv(
        "SUPER_ZYEL_STATE_DIR", str(canonical_dir))
    key_path = tmp_path / "anchor-key.txt"
    anchor_key.save_private(key_path)
    loaded = KeyPair.load_private(key_path)
    chain.fund(b58encode(loaded.public_key))
    by_key = SolanaAnchorProvider(
        loaded, transport=chain, sleep=lambda _s: None)
    assert by_key.pending_derivation == "canonical-state-dir"
    assert by_key.pending_state_path == canonical_dir / (
        "anchor-pending-"
        f"{by_key.anchoring_pubkey_b58}.json")
    assert by_key.publish_record(cp)["reconciliation"] == \
        "persisted"
    assert oct(canonical_dir.stat().st_mode)[-3:] == "700"
    # State dir: deterministic per-pubkey file, created 0700,
    # same path for a second provider (shared reconciliation).
    state_dir = tmp_path / "state"
    chain2 = FakeChain()
    chain2.fund(b58encode(anchor_key.public_key))
    first = SolanaAnchorProvider(
        anchor_key, transport=chain2, sleep=lambda _s: None,
        pending_state_dir=state_dir, confirm_attempts=2)
    second = SolanaAnchorProvider(
        anchor_key, transport=chain2, sleep=lambda _s: None,
        pending_state_dir=state_dir, confirm_attempts=2)
    assert first.pending_derivation == "state-dir"
    assert first.pending_state_path == \
        second.pending_state_path
    assert first.pending_state_path.name == (
        "anchor-pending-"
        f"{first.anchoring_pubkey_b58}.json")
    chain2.confirm_mode = "never"
    assert first.publish_record(cp)["status"] == \
        "submitted-unconfirmed"
    sent = chain2.sent
    assert second.publish_record(cp)["status"] == \
        "submitted-unconfirmed"
    assert chain2.sent == sent  # reconciled, no double fee


def test_m2_pending_identity_mismatch_detected(
        chain, anchor_key, checkpoint, tmp_path):
    # Pending file for another pubkey/genesis at the derived
    # path is refused, not silently adopted.
    cp, _, _ = checkpoint
    pending = tmp_path / "anchor-pending.json"
    other = KeyPair.generate()
    pending.write_text(canonical({
        "format": "super-zyel/anchor-pending v2",
        "anchoring_pubkey": b58encode(other.public_key),
        "entries": {}}))
    prov = provider(chain, anchor_key,
                    pending_state_path=pending)
    with pytest.raises(SolanaAnchorError, match="pending"):
        prov.publish_record(cp)
    assert chain.sent == 0


def test_m3_lock_release_only_own_token_and_steal_race(
        chain, anchor_key, checkpoint, tmp_path):
    cp, _, _ = checkpoint
    pending = tmp_path / "anchor-pending.json"
    prov = provider(chain, anchor_key,
                    pending_state_path=pending,
                    lock_stale_seconds=60)
    handle = prov._acquire_file_lock()
    lock = pending.with_name(pending.name + ".lock")
    assert lock.exists()
    # Holder ages past stale while alive; a second provider
    # steals via rename-and-check.
    old = time.time() - 3600
    os.utime(lock, (old, old))
    thief = provider(chain, anchor_key,
                     pending_state_path=pending,
                     lock_stale_seconds=60)
    stolen = thief._acquire_file_lock()
    assert stolen["token"] != handle["token"]
    # Original holder releasing must NOT delete thief's lock.
    prov._release_file_lock(handle)
    assert lock.exists()
    token, _ = thief._read_lock(lock)
    assert token == stolen["token"]
    # Original holder re-validating before send aborts.
    with pytest.raises(SolanaAnchorError,
                       match="ownership lost"):
        prov._validate_lock_ownership(handle)
    thief._release_file_lock(stolen)
    assert not lock.exists()


def test_m3_heartbeat_keeps_live_lock_from_stale(
        chain, anchor_key, checkpoint, tmp_path):
    pending = tmp_path / "anchor-pending.json"
    prov = provider(chain, anchor_key,
                    pending_state_path=pending,
                    lock_stale_seconds=0.3,
                    lock_timeout_seconds=0.2)
    handle = prov._acquire_file_lock()
    try:
        time.sleep(0.5)  # past stale bound, heartbeat active
        rival = provider(chain, anchor_key,
                         pending_state_path=pending,
                         lock_stale_seconds=0.3,
                         lock_timeout_seconds=0.2)
        with pytest.raises(SolanaAnchorError,
                           match="publish lock"):
            rival._acquire_file_lock()
        prov._validate_lock_ownership(handle)  # still ours
    finally:
        prov._release_file_lock(handle)


def test_m3_publish_aborts_before_fee_when_lock_lost(
        chain, anchor_key, checkpoint, tmp_path):
    # Barrier-style: lock stolen mid-publish (after conflict
    # check, before send) -> abort, no fee. S3: the aborting
    # holder writes NO pending state on lock loss (its
    # cleanup must not clobber the current holder), so its
    # own pre-written entry remains for reconciliation
    # instead of being cleaned by a stale rewrite.
    cp, _, _ = checkpoint
    pending = tmp_path / "anchor-pending.json"
    prov = provider(chain, anchor_key,
                    pending_state_path=pending,
                    lock_stale_seconds=60)
    real_validate = prov._validate_lock_ownership

    def steal_then_validate(handle):
        lock = pending.with_name(pending.name + ".lock")
        lock.write_text(canonical({
            "format": "super-zyel/anchor-publish-lock v1",
            "token": "someone-else", "pid": 99999,
            "anchoring_pubkey": prov.anchoring_pubkey_b58,
            "acquired_at": time.time()}))
        return real_validate(handle)

    prov._validate_lock_ownership = steal_then_validate
    with pytest.raises(SolanaAnchorError,
                       match="ownership lost"):
        prov.publish_record(cp)
    assert chain.sent == 0
    state = json.loads(pending.read_text())
    assert set(state["entries"]) == {"1"}
    assert state["entries"]["1"]["checkpoint_hash"] == \
        cp["hash"]


def test_pending_tampered_bounds_fail_before_fee(
        chain, anchor_key, checkpoint, tmp_path):
    cp, _, signer = checkpoint
    pending = tmp_path / "anchor-pending.json"
    base = {
        "seq": 1, "checkpoint_hash": cp["hash"],
        "signer_fingerprint": signer.fingerprint,
        "tx_signature": b58encode(b"\x01" * 64),
        "last_valid_block_height": 10 ** 12,
        "submitted_at": time.time(),
        "cluster": "devnet",
        "genesis_hash": DEVNET_GENESIS_HASH,
        "anchoring_pubkey": b58encode(anchor_key.public_key)}
    for mutate in (
            {"last_valid_block_height": 10 ** 12},
            {"submitted_at": time.time() + 10 ** 7},
            {"submitted_at": time.time() - 10 ** 7},
            {"cluster": "mainnet-beta"},
            {"tx_signature": "1" + b58encode(b"\x01" * 64)}):
        entry = {**base, "last_valid_block_height": 1150,
                 **mutate}
        pending.write_text(canonical({
            "format": "super-zyel/anchor-pending v2",
            "anchoring_pubkey":
                b58encode(anchor_key.public_key),
            "entries": {"1": entry}}))
        prov = provider(chain, anchor_key,
                        pending_state_path=pending)
        with pytest.raises(SolanaAnchorError, match="pending"):
            prov.publish_record(cp)
        assert chain.sent == 0, mutate



@pytest.mark.skipif(
    os.environ.get("SUPER_ZYEL_LIVE_DEVNET") != "1",
    reason="live devnet test is opt-in "
           "(SUPER_ZYEL_LIVE_DEVNET=1); suite runs offline")
def test_live_devnet_anchor_roundtrip():
    lines = []
    code = run_anchor_demo(out=lines.append)
    assert code == 0, lines
