"""Phase 4 Solana anchoring (devnet): mocked-RPC unit tests.

No network in the suite: a fake transport simulates the chain
(balance, blockhash, sendTransaction, signature listing,
getTransaction) closely enough that publish/fetch/verify run the
real serialization, signing, parsing, and signature
re-verification paths. The live devnet test is opt-in via
SUPER_ZYEL_LIVE_DEVNET=1 and skipped otherwise.
"""
import base64
import os
from datetime import datetime, timezone

import pytest

from evidence_runtime.checkpoint import (
    build_bundle, create_checkpoint, verify_bundle)
from evidence_runtime.cli import main, run_anchor_demo
from evidence_runtime.identity import IdentityRegistry, KeyPair
from evidence_runtime.schema import GENESIS, canonical, sha256_hex
from evidence_runtime.solana_anchor import (
    DEVNET_RPC, MAINNET_RPC, MEMO_PROGRAM_ID, SolanaAnchorError,
    SolanaAnchorProvider, anchor_memo, anchor_payload, b58decode,
    b58encode, build_memo_message, build_signed_memo_transaction,
    parse_anchor_memo)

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

    # -- helpers for tests
    def fund(self, pubkey_b58, lamports=1_000_000_000):
        self.balances[pubkey_b58] = lamports

    def inject(self, tx_bytes):
        parsed = self._parse_tx(tx_bytes)
        self.txs[parsed["signature"]] = parsed
        self.order.append(parsed["signature"])
        return parsed["signature"]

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
        if method == "getBalance":
            return {"context": {"slot": self.slot},
                    "value": self.balances.get(params[0], 0)}
        if method == "getLatestBlockhash":
            return {"context": {"slot": self.slot},
                    "value": {"blockhash": b58encode(BLOCKHASH),
                              "lastValidBlockHeight": 9999}}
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
            fee_payer = self.txs[sig]["message"]["accountKeys"][0]
            self.balances[fee_payer] = \
                self.balances.get(fee_payer, 0) - 5000
            return sig
        if method == "getSignaturesForAddress":
            address, opts = params[0], params[1]
            entries = []
            for sig in reversed(self.order):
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
                entries.append({
                    "signature": sig, "slot": tx["slot"],
                    "err": None, "memo": memo,
                    "blockTime": tx["blockTime"],
                    "confirmationStatus": "confirmed"})
                if len(entries) >= opts.get("limit", 1000):
                    break
            return entries
        if method == "getTransaction":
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
    payload = anchor_payload(cp)
    assert payload == {
        "format": "super-zyel/anchor v1", "seq": 1,
        "checkpoint_hash": cp["hash"],
        "signer_fingerprint": signer.fingerprint}
    memo = anchor_memo(cp)
    assert parse_anchor_memo(memo) == payload
    # Nothing but hash/metadata on-chain: no store content.
    assert "receipts" not in memo and "claim" not in memo
    # Non-canonical spacing, extra fields, wrong format, bool
    # seq: all not anchors.
    assert parse_anchor_memo(memo.replace(":", ": ")) is None
    assert parse_anchor_memo(canonical(
        {**payload, "extra": 1})) is None
    assert parse_anchor_memo(canonical(
        {**payload, "format": "super-zyel/anchor v2"})) is None
    assert parse_anchor_memo(canonical(
        {**payload, "seq": True})) is None
    assert parse_anchor_memo("hello") is None
    assert parse_anchor_memo(None) is None


# ---------------------------------------------------- tx serialization
def test_memo_transaction_serialization_and_signature(checkpoint):
    cp, _, _ = checkpoint
    keypair = KeyPair.generate()
    memo = anchor_memo(cp)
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
    keypair = KeyPair.generate()
    monkeypatch.delenv("SUPER_ZYEL_ALLOW_MAINNET", raising=False)
    with pytest.raises(SolanaAnchorError, match="mainnet"):
        SolanaAnchorProvider(keypair, rpc_url=MAINNET_RPC,
                             transport=chain)
    with pytest.raises(SolanaAnchorError, match="mainnet"):
        SolanaAnchorProvider(keypair, rpc_url=MAINNET_RPC,
                             allow_mainnet=True, transport=chain)
    monkeypatch.setenv("SUPER_ZYEL_ALLOW_MAINNET", "1")
    with pytest.raises(SolanaAnchorError, match="mainnet"):
        SolanaAnchorProvider(keypair, rpc_url=MAINNET_RPC,
                             transport=chain)
    ok = SolanaAnchorProvider(keypair, rpc_url=MAINNET_RPC,
                              allow_mainnet=True, transport=chain)
    assert ok.cluster == "mainnet-beta"  # labelled, never silent
    with pytest.raises(SolanaAnchorError, match="airdrop"):
        ok.request_airdrop()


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
    assert fetch_only.cluster == "devnet"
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
    memo = anchor_memo(cp)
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
        anchor_key, BLOCKHASH, anchor_memo(other))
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


@pytest.mark.skipif(
    os.environ.get("SUPER_ZYEL_LIVE_DEVNET") != "1",
    reason="live devnet test is opt-in "
           "(SUPER_ZYEL_LIVE_DEVNET=1); suite runs offline")
def test_live_devnet_anchor_roundtrip():
    lines = []
    code = run_anchor_demo(out=lines.append)
    assert code == 0, lines
