"""Verifiable ledger checkpoints + proof bundles (roadmap phase 3).

Every store in this runtime is already a hash-chained append-only log
(receipt ledger, semantic memory, planning events, identity events,
cycle receipts): each record carries ``seq`` / ``prev_hash`` / ``hash``
where ``hash = sha256(canonical(record without hash))``. What was
missing, and what audits kept flagging, is the external anchor: without
a head hash recorded somewhere else, truncation to a valid prefix or a
full rewrite is undetectable from a store alone, and a third party had
no way to audit history without trusting our server.

A checkpoint is a signed statement committing to a set of store heads
``{store_name: (length, head_hash, merkle_root, absent)}`` plus a
timestamp, a sequence number, the previous checkpoint's hash
(checkpoints are themselves hash-chained), an explicit ``coverage``
list (the store names committed to), a signed ``retired_stores`` list
(the ONLY way a store may leave coverage between checkpoints), and an
optional signer-rotation proof. A proof bundle packages a checkpoint
with either the full records (small stores) or Merkle inclusion proofs
(specified records, always including the head), so an independent
verifier can recompute everything: checkpoint hash and signature,
checkpoint chain, each store chain to its committed head/length/root,
inclusion proofs, and no truncation, rewrite, or store drop relative
to a previous checkpoint the verifier itself supplies and trusts.

Trust anchor / status semantics (verify_bundle):
  PASS            -- every check passes AND the result is anchored:
                     the checkpoint is signed, its signature verifies,
                     and either (a) the signer fingerprint matches a
                     fingerprint the verifier pinned out of band
                     (seq 1, or with a trusted previous checkpoint
                     also supplied), or (b) a verifier-supplied
                     trusted previous checkpoint is supplied, its
                     signature (when present) verifies, and signer
                     continuity holds (same signer fingerprint, or a
                     valid rotation proof signed by the previous
                     signer authorizing the new fingerprint).
  PASS-UNANCHORED -- every internal-consistency check passes but the
                     verifier has no independent reason to trust the
                     signer or the history: unsigned, signed but
                     unpinned with no trusted previous checkpoint, or
                     seq > 1 whose predecessor the verifier did not
                     supply (replay/fork of a genuine signer's old
                     checkpoint is not excluded). ``signer_id`` in
                     this state is a claimed, unverified string.
                     This is NOT success: see verify_exit_code().
  PASS-SIGNED-MEMO -- internal checks pass and an unrecognised
                     provider returned verifier-checked evidence
                     that the pinned anchoring key signed the exact
                     anchor memo. That proves a signature, NOT
                     on-chain inclusion, confirmation, slot, or
                     cluster (audit a3d4844 M1): a signed-but-never-
                     submitted transaction earns exactly this and
                     no more. ``anchored`` is False; exit 3.
  FAIL            -- any check fails. Malformed/adversarial bundles
                     fail closed; verify_bundle does not raise on
                     bundle content.

An embedded ``previous_checkpoint`` inside a bundle is linkage
display only: it is checked to be well-formed, correctly signed when
signed, and to actually be the predecessor the checkpoint names, but
it is NEVER used as the truncation/continuity/anchoring reference.
Only a previous checkpoint supplied by the verifier counts for that.

Merkle tree (RFC 6962 tree shape, domain-separated leaves):
  leaf(store, record_hash)
        = sha256("super-zyel/merkle/leaf/v2\\0" || store || "\\0"
                 || hash_bytes)
  node(left, right) = sha256(0x01 || left || right)   (RFC 6962)
  empty root(store) = sha256("super-zyel/merkle/empty/v2\\0" || store)
The tree splits at the largest power of two below n (no duplicate-
last padding, so root([a,b,c]) != root([a,b,c,c])). The store name is
bound into every leaf and the empty root, so identical records under
two store names commit to different roots. Consistency between
checkpoints is a real RFC 6962 consistency proof in proofs mode
(``consistency_proof`` / ``verify_consistency``): it proves the
previous tree is an exact prefix of the new tree, not merely that the
old head hash survives somewhere. In full mode the verifier replays
the prefix and compares head/root exactly.

Coverage: checkpointing a subset of stores via the API is allowed,
but the checkpoint records exactly what it covers, a store present in
a trusted previous checkpoint may not silently disappear (signed
retirement record or FAIL), and ``collect_workspace_stores`` commits
explicit absent markers for known-but-missing store files instead of
silently skipping them, so deleting a store file is visible in the
next checkpoint rather than clean.

Chain-agnostic anchoring (phase 4): a checkpoint's ``hash`` is the
exact value an anchoring provider publishes. ``AnchorProvider`` is
the protocol; ``LocalFileAnchorProvider`` (not external
publication) lives here, and ``solana_anchor.SolanaAnchorProvider``
publishes the hash as a Solana memo (devnet by default, mainnet
refused without explicit double acknowledgement). No blockchain
code lives in THIS module; the ledger stays chain-agnostic.

Honest limits: a checkpoint proves consistency with committed heads,
never the truth of the records (producer authenticity, H4, is
unchanged). Signing proves who committed to these heads, assuming key
custody; the ``identity_id`` string is asserted by the signer and is
only as trustworthy as the fingerprint anchoring above (this module
does not consult an identity registry at verify time). Without
external publication (phase 4) an operator can withhold or wholesale-
replace a checkpoint; the verifier catches inconsistency against a
checkpoint/fingerprint it already trusts, and nothing more, unless
it also checks the externally published anchor (phase 4,
``anchor_provider=``), which catches wholesale replacement for an
anchored seq. Format v2
roots/checkpoints are not compatible with v1 (pre-1.0, no v1 bundles
were ever published).
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import re
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Protocol

from ._store_lock import store_lock
from .gate import strict_json
from .identity import (KeyPair, _parse_iso, ed25519_verify,
                       fingerprint as _fp)
from .schema import GENESIS, canonical, now_iso, sha256_hex

CHECKPOINT_FORMAT = "super-zyel/checkpoint v2"
BUNDLE_FORMAT = "super-zyel/proof-bundle v2"
CTX_CHECKPOINT = "super-zyel/checkpoint/v2"
CTX_ROTATION = "super-zyel/signer-rotation/v1"
ROTATION_FORMAT = "super-zyel/signer-rotation v1"
MAX_STORES = 64
MAX_RECORDS_PER_STORE = 100_000
MAX_BUNDLE_BYTES = 64 * 1024 * 1024
MAX_PROOFS = 10_000
MAX_PROOF_NODES = 64
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 4_000_000
MAX_STORE_NAME_CHARS = 128
# A checkpoint timestamped further than this ahead of the verifier's
# clock, or jumping more than this past its predecessor, is absurd
# (signer-asserted time is sanity-checked, never trusted as truth).
MAX_FUTURE_SKEW = timedelta(days=1)
MAX_CHECKPOINT_GAP = timedelta(days=3650)
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SIG_RE = re.compile(r"^[0-9a-f]{128}$")
_STORE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")
_LEAF_DOMAIN = b"super-zyel/merkle/leaf/v2\x00"
_EMPTY_DOMAIN = b"super-zyel/merkle/empty/v2\x00"


# ------------------------------------------------------- json hardening
def _json_structure_error(obj, *, max_depth=MAX_JSON_DEPTH,
                          max_nodes=MAX_JSON_NODES) -> str | None:
    """Iterative structural scan: depth/node caps, JSON-only types,
    string dict keys, finite floats, bounded ints. Runs BEFORE any
    recursive canonicalisation so adversarial nesting fails closed
    instead of raising RecursionError."""
    stack = [(obj, 0)]
    nodes = 0
    while stack:
        value, depth = stack.pop()
        nodes += 1
        if nodes > max_nodes:
            return "structure too large"
        if depth > max_depth:
            return "structure nested too deeply"
        if value is None or isinstance(value, (str, bool)):
            continue
        if type(value) is int:
            if abs(value) >= 2 ** 63:
                return "integer out of range"
            continue
        if type(value) is float:
            if not math.isfinite(value):
                return "non-finite number"
            continue
        if isinstance(value, list):
            stack.extend((item, depth + 1) for item in value)
            continue
        if isinstance(value, dict):
            for key, item in value.items():
                if not isinstance(key, str):
                    return "object key is not a string"
                stack.append((item, depth + 1))
            continue
        return f"non-JSON value of type {type(value).__name__}"
    return None


def _is_hash(v) -> bool:
    return isinstance(v, str) and bool(_HASH_RE.match(v))


def _valid_store_name(name) -> bool:
    return isinstance(name, str) \
        and 0 < len(name) <= MAX_STORE_NAME_CHARS \
        and bool(_STORE_NAME_RE.match(name)) and ".." not in name


# ---------------------------------------------------------------- merkle
def _leaf(store_name: str, record_hash: str) -> bytes:
    return hashlib.sha256(
        _LEAF_DOMAIN + store_name.encode("utf-8") + b"\x00"
        + bytes.fromhex(record_hash)).digest()


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def empty_root(store_name: str = "") -> str:
    return hashlib.sha256(
        _EMPTY_DOMAIN + store_name.encode("utf-8")).hexdigest()


def _largest_pow2_below(n: int) -> int:
    return 1 << ((n - 1).bit_length() - 1)


def _mth(leaves: list[bytes]) -> bytes:
    """RFC 6962 MTH over leaf hashes (len >= 1)."""
    n = len(leaves)
    if n == 1:
        return leaves[0]
    k = _largest_pow2_below(n)
    return _node(_mth(leaves[:k]), _mth(leaves[k:]))


def _leaves(record_hashes, store_name: str) -> list[bytes]:
    return [_leaf(store_name, h) for h in record_hashes]


def merkle_root(record_hashes: list[str], store_name: str = "") -> str:
    """Root over record hashes, bound to ``store_name``. The bare
    default (empty name) exists for the standalone tree API; store
    commits always pass the real store name."""
    if not record_hashes:
        return empty_root(store_name)
    return _mth(_leaves(record_hashes, store_name)).hex()


def inclusion_proof(record_hashes: list[str], index: int,
                    store_name: str = "") -> list[dict]:
    """Sibling path proving record_hashes[index] is in the tree."""
    if type(index) is not int \
            or not 0 <= index < len(record_hashes):
        raise ValueError("inclusion proof index out of range")
    leaves = _leaves(record_hashes, store_name)

    def rec(idx: int, segment: list[bytes]) -> list[dict]:
        if len(segment) == 1:
            return []
        k = _largest_pow2_below(len(segment))
        if idx < k:
            return rec(idx, segment[:k]) + [
                {"side": "right", "hash": _mth(segment[k:]).hex()}]
        return rec(idx - k, segment[k:]) + [
            {"side": "left", "hash": _mth(segment[:k]).hex()}]

    return rec(index, leaves)


def _inclusion_sides(index: int, length: int) -> list[str]:
    if length == 1:
        return []
    k = _largest_pow2_below(length)
    if index < k:
        return _inclusion_sides(index, k) + ["right"]
    return _inclusion_sides(index - k, length - k) + ["left"]


def verify_inclusion(record_hash: str, index: int, length: int,
                     proof, root: str, store_name: str = "") -> bool:
    if not _is_hash(record_hash) or not _is_hash(root):
        return False
    if type(index) is not int or type(length) is not int \
            or length < 1 or length > 2 ** 63 \
            or not 0 <= index < length:
        return False
    if not isinstance(store_name, str):
        return False
    if not isinstance(proof, list) or len(proof) > MAX_PROOF_NODES:
        return False
    sides = _inclusion_sides(index, length)
    if len(proof) != len(sides):
        return False
    node = _leaf(store_name, record_hash)
    for step, expected_side in zip(proof, sides):
        if not isinstance(step, dict) or set(step) != {"side", "hash"}:
            return False
        if step["side"] != expected_side or not _is_hash(step["hash"]):
            return False
        sibling = bytes.fromhex(step["hash"])
        node = _node(sibling, node) if expected_side == "left" \
            else _node(node, sibling)
    return node.hex() == root


def consistency_proof(record_hashes: list[str], first: int,
                      store_name: str = "") -> list[str]:
    """RFC 6962 consistency proof that the first ``first`` records
    are an exact prefix of ``record_hashes``. Empty when first ==
    len(record_hashes) (roots must then be equal)."""
    n = len(record_hashes)
    if type(first) is not int or not 0 < first <= n:
        raise ValueError("consistency proof first out of range")
    leaves = _leaves(record_hashes, store_name)

    def subproof(m: int, segment: list[bytes], complete: bool):
        if m == len(segment):
            return [] if complete else [_mth(segment).hex()]
        k = _largest_pow2_below(len(segment))
        if m <= k:
            return subproof(m, segment[:k], complete) + [
                _mth(segment[k:]).hex()]
        return subproof(m - k, segment[k:], False) + [
            _mth(segment[:k]).hex()]

    return subproof(first, leaves, True)


def verify_consistency(first: int, first_root: str, second: int,
                       second_root: str, proof) -> bool:
    """Verify an RFC 6962 consistency proof: reconstruct both roots
    from the proof nodes (mirroring SUBPROOF structure) and compare
    against the committed roots. ``first_root`` is only used to seed
    the case where the first tree is an exact left subtree, exactly
    as in RFC 6962 verification; the second root then binds it."""
    if type(first) is not int or type(second) is not int \
            or not 0 < first <= second or second > 2 ** 32:
        return False
    if not _is_hash(first_root) or not _is_hash(second_root):
        return False
    if not isinstance(proof, list) or len(proof) > MAX_PROOF_NODES \
            or not all(_is_hash(node) for node in proof):
        return False
    if first == second:
        return proof == [] and first_root == second_root
    nodes = iter(bytes.fromhex(node) for node in proof)
    consumed = 0

    def rec(m: int, n: int, complete: bool):
        """Return (first_root_of_segment, root_of_segment) or None."""
        nonlocal consumed
        if m == n:
            if complete:
                known = bytes.fromhex(first_root)
                return known, known
            node = next(nodes, None)
            if node is None:
                return None
            consumed += 1
            return node, node
        k = _largest_pow2_below(n)
        if m <= k:
            left = rec(m, k, complete)
            if left is None:
                return None
            right = next(nodes, None)
            if right is None:
                return None
            consumed += 1
            return left[0], _node(left[1], right)
        right = rec(m - k, n - k, False)
        if right is None:
            return None
        left_hash = next(nodes, None)
        if left_hash is None:
            return None
        consumed += 1
        return _node(left_hash, right[0]), _node(left_hash, right[1])

    result = rec(first, second, True)
    if result is None or consumed != len(proof):
        return False
    return result[0].hex() == first_root \
        and result[1].hex() == second_root


# ------------------------------------------------------------- validation
def validate_records(records, store_name: str = "store") -> list[str]:
    """Chain validation shared by every store shape in this runtime."""
    errors = []
    if not isinstance(records, list):
        return [f"{store_name}: records must be a list"]
    if len(records) > MAX_RECORDS_PER_STORE:
        return [f"{store_name}: too many records"]
    prev = GENESIS
    for i, rec in enumerate(records, start=1):
        if not isinstance(rec, dict):
            errors.append(f"{store_name}[{i}]: not an object")
            continue
        structure_error = _json_structure_error(rec)
        if structure_error:
            errors.append(f"{store_name}[{i}]: {structure_error}")
            continue
        if type(rec.get("seq")) is not int or rec.get("seq") != i:
            errors.append(f"{store_name}[{i}]: seq mismatch")
        if rec.get("prev_hash") != prev:
            errors.append(f"{store_name}[{i}]: prev_hash mismatch")
        if not _is_hash(rec.get("hash")):
            errors.append(f"{store_name}[{i}]: malformed hash")
            continue
        body = {k: v for k, v in rec.items() if k != "hash"}
        try:
            recomputed = sha256_hex(canonical(body))
        except (TypeError, ValueError, RecursionError):
            errors.append(f"{store_name}[{i}]: not canonical JSON")
            continue
        if recomputed != rec["hash"]:
            errors.append(f"{store_name}[{i}]: hash does not recompute")
        prev = rec["hash"]
    return errors


def store_commit(records: list[dict] | None, store_name: str) -> dict:
    """Commitment for one store. ``records=None`` is the explicit
    absent marker (known store, file missing); ``[]`` is a present
    but empty store. The two are deliberately distinguishable."""
    if records is None:
        return {"length": 0, "head_hash": GENESIS,
                "merkle_root": empty_root(store_name), "absent": True}
    hashes = [r["hash"] for r in records]
    return {"length": len(records),
            "head_hash": hashes[-1] if hashes else GENESIS,
            "merkle_root": merkle_root(hashes, store_name),
            "absent": False}


def _commit_core(commit: dict) -> tuple:
    return (commit["length"], commit["head_hash"],
            commit["merkle_root"])


def _validate_commit(name, commit) -> list[str]:
    if not isinstance(commit, dict) or set(commit) != {
            "length", "head_hash", "merkle_root", "absent"}:
        return [f"store {name}: commit has wrong shape"]
    errors = []
    length = commit["length"]
    if type(length) is not int or length < 0 \
            or length > MAX_RECORDS_PER_STORE:
        errors.append(f"store {name}: length invalid")
        length = None
    if not _is_hash(commit["head_hash"]):
        errors.append(f"store {name}: head_hash malformed")
    if not _is_hash(commit["merkle_root"]):
        errors.append(f"store {name}: merkle_root malformed")
    if type(commit["absent"]) is not bool:
        errors.append(f"store {name}: absent must be a bool")
    if length == 0:
        if commit["head_hash"] != GENESIS:
            errors.append(
                f"store {name}: empty store head must be genesis")
        if isinstance(name, str) \
                and commit["merkle_root"] != empty_root(name):
            errors.append(
                f"store {name}: empty store root must be the "
                "defined empty root")
    elif length is not None and commit["head_hash"] == GENESIS:
        errors.append(
            f"store {name}: non-empty store head must not be genesis")
    if commit["absent"] is True and length not in (0, None):
        errors.append(f"store {name}: absent store must have length 0")
    return errors


# ------------------------------------------------------------- checkpoint
def _checkpoint_body(cp: dict) -> dict:
    return {k: v for k, v in cp.items()
            if k not in ("hash", "signature")}


def checkpoint_hash(cp: dict) -> str:
    return sha256_hex(canonical(_checkpoint_body(cp)))


def _signing_bytes(cp: dict) -> bytes:
    return (CTX_CHECKPOINT + "\n"
            + canonical(_checkpoint_body(cp))).encode("utf-8")


def _rotation_statement(seq: int, prev_checkpoint_hash: str,
                        prev_fingerprint: str,
                        new_fingerprint: str) -> dict:
    return {"format": ROTATION_FORMAT, "seq": seq,
            "prev_checkpoint_hash": prev_checkpoint_hash,
            "prev_fingerprint": prev_fingerprint,
            "new_fingerprint": new_fingerprint}


def _rotation_signing_bytes(statement: dict) -> bytes:
    return (CTX_ROTATION + "\n"
            + canonical(statement)).encode("utf-8")


def create_checkpoint(stores: dict[str, list[dict] | None], *, seq: int,
                      prev_checkpoint: dict | None = None,
                      signer_keypair: KeyPair | None = None,
                      signer_id: str | None = None,
                      identity_registry=None,
                      expected_registry_anchor=None,
                      expected_genesis_fingerprint: str | None = None,
                      accept_unanchored_identity: bool = False,
                      retire_stores=(),
                      rotation_prev_keypair: KeyPair | None = None,
                      created_at: str | None = None) -> dict:
    """Commit to store heads (``None`` value = explicit absent
    marker). Signed when a keypair is supplied; when an identity
    registry is supplied the signer must be a registered identity
    whose current key matches and who holds the checkpoint_sign
    scope (directly or by delegation is NOT accepted here:
    checkpoint signing is a direct-scope act, documented). Pin
    that registry with expected_registry_anchor /
    expected_genesis_fingerprint (or constructor pins): an
    unpinned registry's grants are asserted by whoever wrote the
    file, so signing under its authority is refused by default
    (audit eca06e3 N1); accept_unanchored_identity=True is the
    explicit opt-in, and the resulting checkpoint still only
    earns verifier anchoring via fingerprint/previous pinning.

    Coverage may shrink vs ``prev_checkpoint`` only via
    ``retire_stores`` (recorded, signed, in the checkpoint). A signer
    change vs a signed prev checkpoint requires
    ``rotation_prev_keypair`` (the previous signer's key) to sign a
    rotation statement authorizing the new fingerprint.

    Self-consistency (audit eca06e3 N4): before returning, the
    checkpoint is packaged with the very stores it commits to and
    run through verify_bundle (signer pinned to itself, prev
    checkpoint supplied as trusted). Anything the verifier would
    FAIL -- added store vs prev, truncated/rewritten prefix,
    absurd timestamp -- is refused here instead of minted."""
    if not isinstance(stores, dict) or not stores \
            or len(stores) > MAX_STORES:
        raise ValueError("stores must be a non-empty dict within caps")
    if type(seq) is not int or seq < 1:
        raise ValueError("checkpoint seq must be a positive int")
    created = created_at or now_iso()
    if _parse_iso(created) is None:
        raise ValueError("created_at must be ISO-8601 with timezone")
    prev_hash = GENESIS
    retired = []
    if prev_checkpoint is not None:
        errors = validate_checkpoint_shape(prev_checkpoint)
        if errors:
            raise ValueError(f"invalid prev checkpoint: {errors}")
        if prev_checkpoint["signer"] is not None and not \
                verify_checkpoint_signature(prev_checkpoint):
            raise ValueError(
                "prev checkpoint signature does not verify; "
                "refusing to chain onto it")
        if seq != prev_checkpoint["seq"] + 1:
            raise ValueError(
                "checkpoint seq must be prev seq + 1 (no gaps, "
                "no regression)")
        if _parse_iso(created) < _parse_iso(
                prev_checkpoint["created_at"]):
            raise ValueError(
                "checkpoint created_at must not precede prev "
                "checkpoint created_at")
        prev_hash = prev_checkpoint["hash"]
        retire_names = list(retire_stores or ())
        if not all(isinstance(name, str) for name in retire_names):
            raise ValueError("retire_stores must be store names")
        if len(set(retire_names)) != len(retire_names):
            raise ValueError("retire_stores contains duplicates")
        for name in retire_names:
            if name in stores:
                raise ValueError(
                    f"store {name!r} is both covered and retired")
            prev_commit = prev_checkpoint["stores"].get(name) \
                if isinstance(name, str) else None
            if prev_commit is None:
                raise ValueError(
                    f"cannot retire store {name!r}: absent from "
                    "prev checkpoint")
            retired.append({
                "store": name,
                "prev_length": prev_commit["length"],
                "prev_head_hash": prev_commit["head_hash"]})
        retired.sort(key=lambda entry: entry["store"])
        dropped = set(prev_checkpoint["stores"]) - set(stores) \
            - set(retire_names)
        if dropped:
            raise ValueError(
                f"stores dropped vs prev checkpoint without "
                f"retirement: {sorted(dropped)}")
    elif seq != 1:
        raise ValueError("first checkpoint must have seq 1")
    elif retire_stores:
        raise ValueError("retire_stores requires a prev checkpoint")
    commits = {}
    for name, records in stores.items():
        if not _valid_store_name(name):
            raise ValueError(f"invalid store name: {name!r}")
        if records is not None:
            errors = validate_records(records, name)
            if errors:
                raise ValueError(
                    f"refusing to checkpoint invalid store: "
                    f"{errors[:3]}")
        commits[name] = store_commit(records, name)
    signer = None
    if signer_keypair is not None:
        if not isinstance(signer_keypair, KeyPair):
            raise ValueError("signer_keypair must be a KeyPair")
        if not isinstance(signer_id, str) or not signer_id:
            raise ValueError("signer_id required when signing")
        fp = signer_keypair.fingerprint
        if identity_registry is not None:
            identity_registry.check_expected()
            if expected_registry_anchor is not None or \
                    expected_genesis_fingerprint is not None:
                identity_registry.check_expected(
                    expected_anchor=expected_registry_anchor,
                    expected_genesis_fingerprint=
                    expected_genesis_fingerprint)
            if not identity_registry.anchored(
                    expected_anchor=expected_registry_anchor,
                    expected_genesis_fingerprint=
                    expected_genesis_fingerprint) and \
                    not accept_unanchored_identity:
                raise ValueError(
                    "checkpoint signing against an unpinned "
                    "identity registry refused: pin the genesis "
                    "fingerprint or a registry anchor, or pass "
                    "accept_unanchored_identity=True")
            identity = identity_registry.get(signer_id)
            if identity is None or identity.status != "active":
                raise ValueError(
                    f"signer {signer_id!r} is not an active identity")
            if identity.fingerprint != fp:
                raise ValueError(
                    "signer key is not the identity's current key")
            if "checkpoint_sign" not in identity.scopes:
                raise ValueError(
                    f"identity {signer_id!r} lacks checkpoint_sign scope")
        signer = {"identity_id": signer_id, "fingerprint": fp,
                  "public_key": signer_keypair.public_key.hex()}
    elif identity_registry is not None:
        raise ValueError(
            "identity_registry supplied but no signer keypair: "
            "refusing to silently emit an unsigned checkpoint")
    elif signer_id is not None:
        raise ValueError(
            "signer_id supplied without a signer keypair: "
            "refusing to silently drop the claimed signer")
    if type(accept_unanchored_identity) is not bool:
        raise ValueError(
            "accept_unanchored_identity must be a bool")
    if identity_registry is None and (
            expected_registry_anchor is not None
            or expected_genesis_fingerprint is not None
            or accept_unanchored_identity):
        raise ValueError(
            "identity options supplied without an identity "
            "registry")
    rotation = None
    prev_signer = prev_checkpoint["signer"] \
        if prev_checkpoint is not None else None
    if prev_signer is not None and signer is not None \
            and signer["fingerprint"] != prev_signer["fingerprint"]:
        if rotation_prev_keypair is None:
            raise ValueError(
                "signer changed vs prev checkpoint: rotation proof "
                "required (rotation_prev_keypair)")
        if not isinstance(rotation_prev_keypair, KeyPair) \
                or rotation_prev_keypair.fingerprint \
                != prev_signer["fingerprint"]:
            raise ValueError(
                "rotation_prev_keypair is not the prev signer's key")
        statement = _rotation_statement(
            seq, prev_hash, prev_signer["fingerprint"],
            signer["fingerprint"])
        rotation = {
            "prev_fingerprint": prev_signer["fingerprint"],
            "new_fingerprint": signer["fingerprint"],
            "prev_public_key":
                rotation_prev_keypair.public_key.hex(),
            "signature": rotation_prev_keypair.sign(
                _rotation_signing_bytes(statement)).hex()}
    elif rotation_prev_keypair is not None:
        raise ValueError(
            "rotation_prev_keypair supplied but no signer change "
            "vs a signed prev checkpoint")
    cp = {"format": CHECKPOINT_FORMAT, "seq": seq,
          "prev_checkpoint_hash": prev_hash,
          "created_at": created,
          "stores": commits,
          "coverage": sorted(commits),
          "retired_stores": retired,
          "signer": signer, "signer_rotation": rotation,
          "signature": None}
    cp["hash"] = checkpoint_hash(cp)
    if signer_keypair is not None:
        cp["signature"] = signer_keypair.sign(_signing_bytes(cp)).hex()
    # N4: never mint a checkpoint our own verifier FAILs. Package
    # it with the stores it commits to and verify with the
    # strongest anchor available at creation (own fingerprint
    # pinned, prev checkpoint trusted). PASS-UNANCHORED here is
    # fine (unsigned, or seq>1 continuity the creator cannot
    # anchor for a future verifier); FAIL is refused.
    bundle = build_bundle(cp, stores,
                          previous_checkpoint=prev_checkpoint)
    result = verify_bundle(
        bundle,
        expected_fingerprint=signer["fingerprint"] if signer
        else None,
        previous_checkpoint=prev_checkpoint,
        require_signed=signer is not None)
    if result["status"] == "FAIL":
        failed = [f"{c['name']}: {c['detail']}"
                  for c in result["checks"]
                  if c["status"] == "fail"]
        raise ValueError(
            "refusing to mint a checkpoint its own verifier "
            f"FAILs: {failed}")
    return cp


def _validate_rotation(cp: dict) -> list[str]:
    rotation = cp["signer_rotation"]
    if rotation is None:
        return []
    if not isinstance(rotation, dict) or set(rotation) != {
            "prev_fingerprint", "new_fingerprint",
            "prev_public_key", "signature"}:
        return ["signer_rotation has wrong shape"]
    errors = []
    if cp["seq"] == 1:
        errors.append("seq 1 checkpoint cannot carry a rotation")
    if cp["signer"] is None:
        errors.append("rotation present on unsigned checkpoint")
    elif rotation["new_fingerprint"] != cp["signer"]["fingerprint"]:
        errors.append(
            "rotation new_fingerprint is not the checkpoint signer")
    if not _is_hash(rotation["prev_fingerprint"]):
        errors.append("rotation prev_fingerprint malformed")
    if rotation["prev_fingerprint"] == rotation["new_fingerprint"]:
        errors.append("rotation prev and new fingerprints identical")
    pk = rotation["prev_public_key"]
    if not isinstance(pk, str) or not _HEX64_RE.match(pk):
        errors.append("rotation prev_public_key malformed")
    elif _fp(bytes.fromhex(pk)) != rotation["prev_fingerprint"]:
        errors.append(
            "rotation prev_fingerprint does not match prev_public_key")
    if not isinstance(rotation["signature"], str) \
            or not _SIG_RE.match(rotation["signature"]):
        errors.append("rotation signature malformed")
    return errors


def _rotation_signature_ok(cp: dict) -> bool:
    rotation = cp["signer_rotation"]
    statement = _rotation_statement(
        cp["seq"], cp["prev_checkpoint_hash"],
        rotation["prev_fingerprint"], rotation["new_fingerprint"])
    try:
        return ed25519_verify(
            bytes.fromhex(rotation["prev_public_key"]),
            _rotation_signing_bytes(statement),
            bytes.fromhex(rotation["signature"]))
    except (ValueError, TypeError):
        return False


def validate_checkpoint_shape(cp) -> list[str]:
    """Structural validation. Never raises on adversarial input."""
    try:
        return _validate_checkpoint_shape(cp)
    except (TypeError, ValueError, KeyError, AttributeError,
            RecursionError):
        return ["checkpoint is malformed"]


def _validate_checkpoint_shape(cp) -> list[str]:
    if not isinstance(cp, dict) or set(cp) != {
            "format", "seq", "prev_checkpoint_hash", "created_at",
            "stores", "coverage", "retired_stores", "signer",
            "signer_rotation", "signature", "hash"}:
        return ["checkpoint has wrong shape"]
    structure_error = _json_structure_error(cp)
    if structure_error:
        return [f"checkpoint {structure_error}"]
    errors = []
    if cp["format"] != CHECKPOINT_FORMAT:
        errors.append("unknown checkpoint format")
    if type(cp["seq"]) is not int or cp["seq"] < 1:
        errors.append("seq must be a positive int")
    if not _is_hash(cp["prev_checkpoint_hash"]):
        errors.append("prev_checkpoint_hash malformed")
    if cp["seq"] == 1 and cp["prev_checkpoint_hash"] != GENESIS:
        errors.append("seq 1 checkpoint prev must be genesis")
    if not isinstance(cp["created_at"], str) or not cp["created_at"]:
        errors.append("created_at must be a non-empty string")
    elif _parse_iso(cp["created_at"]) is None:
        errors.append("created_at is not ISO-8601 with timezone")
    stores_ok = isinstance(cp["stores"], dict) and bool(cp["stores"]) \
        and len(cp["stores"]) <= MAX_STORES
    if not stores_ok:
        errors.append("stores must be a non-empty dict within caps")
    else:
        for name, commit in cp["stores"].items():
            if not _valid_store_name(name):
                errors.append(f"invalid store name {name!r}")
            errors.extend(_validate_commit(name, commit))
    coverage = cp["coverage"]
    if not isinstance(coverage, list) \
            or not all(isinstance(name, str) for name in coverage):
        errors.append("coverage must be a list of store names")
    elif stores_ok and coverage != sorted(cp["stores"]):
        errors.append("coverage does not match committed stores")
    retired = cp["retired_stores"]
    if not isinstance(retired, list) or len(retired) > MAX_STORES:
        errors.append("retired_stores must be a list within caps")
    else:
        seen = set()
        for entry in retired:
            if not isinstance(entry, dict) or set(entry) != {
                    "store", "prev_length", "prev_head_hash"}:
                errors.append("retired_stores entry has wrong shape")
                continue
            if not _valid_store_name(entry["store"]):
                errors.append("retired store name invalid")
            elif entry["store"] in seen:
                errors.append("retired store listed twice")
            elif stores_ok and entry["store"] in cp["stores"]:
                errors.append(
                    "retired store is also in coverage")
            seen.add(entry["store"])
            if type(entry["prev_length"]) is not int \
                    or not 0 <= entry["prev_length"] \
                    <= MAX_RECORDS_PER_STORE:
                errors.append("retired prev_length invalid")
            if not _is_hash(entry["prev_head_hash"]):
                errors.append("retired prev_head_hash malformed")
        if cp["seq"] == 1 and retired:
            errors.append("seq 1 checkpoint cannot retire stores")
    signer = cp["signer"]
    if signer is None:
        if cp["signature"] is not None:
            errors.append("signature present without signer")
    elif not isinstance(signer, dict) or set(signer) != {
            "identity_id", "fingerprint", "public_key"}:
        errors.append("signer has wrong shape")
    else:
        if not isinstance(signer["identity_id"], str) \
                or not signer["identity_id"]:
            errors.append("signer identity_id invalid")
        if not _is_hash(signer["fingerprint"]):
            errors.append("signer fingerprint malformed")
        pk = signer["public_key"]
        if not isinstance(pk, str) or not _HEX64_RE.match(pk):
            errors.append("signer public_key malformed")
        elif _fp(bytes.fromhex(pk)) != signer["fingerprint"]:
            errors.append("signer fingerprint does not match public_key")
        if not isinstance(cp["signature"], str) \
                or not _SIG_RE.match(cp["signature"]):
            errors.append("signature malformed")
    errors.extend(_validate_rotation(cp))
    if not _is_hash(cp["hash"]):
        errors.append("hash malformed")
    elif not errors:
        try:
            if checkpoint_hash(cp) != cp["hash"]:
                errors.append("checkpoint hash does not recompute")
        except (TypeError, ValueError, RecursionError):
            errors.append("checkpoint is not canonical JSON")
    return errors


def verify_checkpoint_signature(cp: dict) -> bool:
    if not isinstance(cp, dict) or cp.get("signer") is None \
            or cp.get("signature") is None:
        return False
    try:
        return ed25519_verify(
            bytes.fromhex(cp["signer"]["public_key"]),
            _signing_bytes(cp), bytes.fromhex(cp["signature"]))
    except (ValueError, TypeError, KeyError, AttributeError,
            RecursionError):
        return False


# ----------------------------------------------------------------- bundle
def build_bundle(checkpoint: dict,
                 stores: dict[str, list[dict] | None], *,
                 previous_checkpoint: dict | None = None,
                 proof_indices: dict[str, list[int]] | None = None
                 ) -> dict:
    """Package a checkpoint with full records, or with Merkle
    inclusion proofs for the named indices per store (proofs mode
    for a store iff it appears in proof_indices; the head record's
    proof is always included). When ``previous_checkpoint`` is
    supplied it is embedded for linkage and used to generate
    consistency proofs; embedding does not make it trusted -- the
    verifier must supply its own trusted copy for continuity or
    anchoring credit."""
    errors = validate_checkpoint_shape(checkpoint)
    if errors:
        raise ValueError(f"invalid checkpoint: {errors}")
    if previous_checkpoint is not None:
        errors = validate_checkpoint_shape(previous_checkpoint)
        if errors:
            raise ValueError(
                f"invalid previous checkpoint: {errors}")
    if not isinstance(stores, dict) \
            or set(stores) != set(checkpoint["stores"]):
        raise ValueError(
            "bundle stores must match checkpoint stores exactly")
    proof_indices = proof_indices or {}
    if not isinstance(proof_indices, dict) \
            or not set(proof_indices) <= set(stores):
        raise ValueError("proof_indices names an unknown store")
    out_stores = {}
    for name, records in stores.items():
        commit = checkpoint["stores"][name]
        if records is None:
            if not commit["absent"]:
                raise ValueError(
                    f"store {name} absent in bundle but present "
                    "in checkpoint")
            if name in proof_indices:
                raise ValueError(
                    f"proof_indices for absent store {name}")
            out_stores[name] = {"mode": "absent"}
            continue
        if commit["absent"]:
            raise ValueError(
                f"store {name} present in bundle but absent "
                "in checkpoint")
        errors = validate_records(records, name)
        if errors:
            raise ValueError(f"invalid store {name}: {errors[:3]}")
        if store_commit(records, name) != commit:
            raise ValueError(
                f"store {name} does not match checkpoint commit")
        if name in proof_indices:
            indices = proof_indices[name]
            if not isinstance(indices, (list, tuple)) or any(
                    type(i) is not int
                    or not 0 <= i < len(records) for i in indices):
                raise ValueError(
                    f"proof index out of range for store {name}")
            wanted = sorted(set(indices))
            if records and (len(records) - 1) not in wanted:
                wanted.append(len(records) - 1)
                wanted.sort()
            hashes = [r["hash"] for r in records]
            entry = {"mode": "proofs", "proofs": [
                {"index": index, "record_hash": hashes[index],
                 "proof": inclusion_proof(hashes, index, name)}
                for index in wanted]}
            if previous_checkpoint is not None:
                prev_commit = previous_checkpoint["stores"].get(name)
                if prev_commit and prev_commit["length"] > 0 \
                        and prev_commit["length"] <= len(records):
                    entry["consistency_proof"] = {
                        "first_length": prev_commit["length"],
                        "proof": consistency_proof(
                            hashes, prev_commit["length"], name)}
            out_stores[name] = entry
        else:
            out_stores[name] = {"mode": "full",
                                "records": json.loads(
                                    json.dumps(records))}
    bundle = {"format": BUNDLE_FORMAT, "checkpoint": checkpoint,
              "previous_checkpoint": previous_checkpoint,
              "stores": out_stores}
    if len(canonical(bundle).encode("utf-8")) > MAX_BUNDLE_BYTES:
        raise ValueError("bundle exceeds size cap")
    return bundle


def _check(name, ok, detail):
    return {"name": name, "status": "pass" if ok else "fail",
            "detail": detail}


def _warn(name, detail):
    return {"name": name, "status": "warn", "detail": detail}


# ------------------------------------------------- anchor evidence (N1/M1)
# Anchored (on-chain) credit requires inclusion, which only the
# recognised SolanaAnchorProvider fetch can establish here: it
# identifies the cluster from the endpoint genesis hash, finds
# the transaction in the pinned key's history, and re-verifies
# the anchoring key's signature locally. Recognition is identity
# against the real class object, never module/qualname strings
# (audit ee34709 S1), and even a recognised record must carry
# evidence this verifier re-verifies before anchored credit. Record-carried evidence
# (signed message + signature + memo) re-checked by THIS
# verifier proves only that the anchoring key once signed the
# memo -- not that the transaction landed, confirmed, or belongs
# to the claimed cluster (audit a3d4844 M1) -- so evidence alone
# earns PASS-SIGNED-MEMO, never anchored credit.
# ``external_publication = True`` on an arbitrary object is an
# assertion, not publication, and earns no credit by itself.
# Known cluster genesis hashes, mirrored from solana_anchor
# (importing it here would be circular); the verifier's own
# expectation is checked against these, never against
# record-asserted cluster/genesis fields.
_ANCHOR_GENESIS_CLUSTERS = {
    "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG": "devnet",
    "4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY": "testnet",
    "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d": "mainnet-beta",
}
_ANCHOR_CLUSTER_GENESIS = {
    v: k for k, v in _ANCHOR_GENESIS_CLUSTERS.items()}
_B58_ALPHABET = ("123456789ABCDEFGHJKLMNPQRSTUVWXYZ"
                 "abcdefghijkmnopqrstuvwxyz")
_B58_INDEX = {c: i for i, c in enumerate(_B58_ALPHABET)}


def _b58decode(text):
    if not isinstance(text, str) or not text or \
            any(c not in _B58_INDEX for c in text):
        raise ValueError("invalid base58")
    zeros = len(text) - len(text.lstrip("1"))
    n = 0
    for c in text:
        n = n * 58 + _B58_INDEX[c]
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\x00" * zeros + body


def _recognised_solana_provider(provider) -> bool:
    """Exact-type recognition by identity against the real
    SolanaAnchorProvider class object (audit ee34709 S1).
    The import is lazy because solana_anchor imports this
    module; by call time both are loaded. String equality on
    ``__module__``/``__qualname__`` is NOT recognition: those
    are mutable attributes any duck object (or a metaclass
    spoofing them) can claim, which previously let a fabricated
    record earn anchored PASS with no signature or evidence.
    A subclass, spoofed-name, or metaclass-spoofed provider is
    NOT recognised; it falls to the evidence path, where
    evidence proves a signed memo only."""
    try:
        from .solana_anchor import SolanaAnchorProvider
    except Exception:
        return False
    return type(provider) is SolanaAnchorProvider


def _anchor_evidence_payload(record, cp, signer_fp,
                             expected_anchoring_pubkey):
    """Re-verify record-carried anchor evidence and return the
    memo payload it proves, or None: the anchoring key's
    Ed25519 signature over the transaction message, the memo
    inside that message, and the memo's binding to this
    checkpoint (seq/hash/signer, genesis for v2). This proves
    a signature over the memo only -- never inclusion,
    confirmation, slot, or cluster (audit a3d4844 M1); the
    record's asserted status/slot/cluster/genesis fields are
    not consulted here at all."""
    try:
        evidence = record.get("evidence")
        if not isinstance(evidence, dict):
            return None
        message = base64.b64decode(
            evidence["message_b64"], validate=True)
        signature = _b58decode(evidence["signature_b58"])
        memo = evidence["memo"]
        pubkey = _b58decode(expected_anchoring_pubkey)
        if len(pubkey) != 32 or len(signature) != 64 \
                or not message or len(message) > 1232 \
                or not isinstance(memo, str):
            return None
        if pubkey not in message:
            return None
        if not ed25519_verify(pubkey, message, signature):
            return None
        if record.get("tx_signature") != evidence["signature_b58"]:
            return None
        payload = strict_json(memo.encode("utf-8"))
        if not isinstance(payload, dict) \
                or canonical(payload) != memo \
                or memo.encode("utf-8") not in message:
            return None
        if payload.get("seq") != cp["seq"] \
                or payload.get("checkpoint_hash") != cp["hash"] \
                or payload.get("signer_fingerprint") != signer_fp:
            return None
        if payload.get("format") == "super-zyel/anchor v2":
            genesis = payload.get("genesis_hash")
            if not isinstance(genesis, str):
                return None
            try:
                raw = _b58decode(genesis)
            except ValueError:
                return None
            if len(raw) != 32:
                return None
            return payload
        if payload.get("format") == "super-zyel/anchor v1":
            return payload if "genesis_hash" not in payload \
                else None
        return None
    except Exception:
        return None


def verify_exit_code(result: dict) -> int:
    """CLI exit mapping: PASS=0, FAIL=1, PASS-UNANCHORED=3,
    PASS-SIGNED-MEMO=3 (distinct from usage errors; neither
    unanchored nor signed-memo is success)."""
    return {"PASS": 0, "FAIL": 1, "PASS-UNANCHORED": 3,
            "PASS-SIGNED-MEMO": 3}.get(
        result.get("status"), 1)


def verify_bundle(bundle, *, expected_fingerprint: str | None = None,
                  previous_checkpoint: dict | None = None,
                  require_signed: bool = False,
                  anchor_provider=None,
                  expected_anchoring_pubkey: str | None = None,
                  expected_anchor_genesis_hash: str | None = None,
                  expected_anchor_cluster: str | None = None,
                  ) -> dict:
    """Independent verification. Returns {status, signed, anchored,
    signed_memo,
    signer_id, signer_fingerprint, checks} where status is PASS,
    PASS-UNANCHORED, or FAIL (see module docstring for the exact
    anchoring rules). ``previous_checkpoint`` must be a copy the
    VERIFIER trusts; the bundle's embedded copy earns no continuity
    or anchoring credit. Never raises on bundle content.

    Phase 4: ``anchor_provider`` plus a verifier-pinned
    ``expected_anchoring_pubkey`` (base58) makes the verifier
    check the checkpoint hash against the externally published
    anchor for its seq. Anchored (on-chain) credit requires
    inclusion established by the recognised
    SolanaAnchorProvider fetch, plus -- when the verifier
    supplies ``expected_anchor_genesis_hash`` and/or
    ``expected_anchor_cluster`` -- a match against that
    expectation; record-asserted cluster/genesis/status/slot
    fields are never trusted (audit a3d4844 M1). Record-carried
    evidence (signed message + memo) from an unrecognised
    provider proves only that the pinned key signed the memo:
    PASS-SIGNED-MEMO, anchored=False, exit 3, explicitly not
    on-chain; evidence bound to a genesis other than the
    verifier's expected genesis/cluster earns not even that
    for the claimed cluster. A self-declared
    ``external_publication`` flag, an unpinned provider, a local
    file, or an unidentified duck-typed object without
    evidence earns at most PASS-UNANCHORED, labelled, and is
    never described as on-chain. When a pin is supplied with a
    recognised provider the anchor is expected: missing,
    mismatching, wrong-cluster, unconfirmed, or provider-error
    anchors are FAIL -- never a plain PASS, never silently
    downgraded. A matching confirmed anchor from the pinned
    pubkey is itself a trust anchor for a signed checkpoint:
    the hash provably existed by the anchor's slot and cannot
    be wholesale-replaced for that seq without detection. It
    still proves existence, not record truth."""
    try:
        return _verify_bundle(
            bundle, expected_fingerprint=expected_fingerprint,
            previous_checkpoint=previous_checkpoint,
            require_signed=require_signed,
            anchor_provider=anchor_provider,
            expected_anchoring_pubkey=expected_anchoring_pubkey,
            expected_anchor_genesis_hash=
            expected_anchor_genesis_hash,
            expected_anchor_cluster=expected_anchor_cluster)
    except Exception as exc:  # fail closed on adversarial input
        return {"status": "FAIL", "signed": False, "anchored": False,
                "signed_memo": False,
                "signer_id": None, "signer_fingerprint": None,
                "checks": [_check(
                    "bundle:malformed", False,
                    f"verification failed closed: "
                    f"{type(exc).__name__}")]}


def _fail_result(checks, signed=False, signer_id=None,
                 signer_fingerprint=None):
    return {"status": "FAIL", "signed": signed, "anchored": False,
            "signed_memo": False,
            "signer_id": signer_id,
            "signer_fingerprint": signer_fingerprint,
            "checks": checks}


def _verify_bundle(bundle, *, expected_fingerprint,
                   previous_checkpoint, require_signed,
                   anchor_provider=None,
                   expected_anchoring_pubkey=None,
                   expected_anchor_genesis_hash=None,
                   expected_anchor_cluster=None) -> dict:
    checks = []
    if not isinstance(bundle, dict) or set(bundle) != {
            "format", "checkpoint", "previous_checkpoint", "stores"} \
            or bundle.get("format") != BUNDLE_FORMAT:
        return _fail_result([_check(
            "bundle:format", False, "wrong bundle shape/format")])
    structure_error = _json_structure_error(bundle)
    if structure_error:
        return _fail_result([_check(
            "bundle:format", False, structure_error)])
    try:
        if len(canonical(bundle).encode("utf-8")) > MAX_BUNDLE_BYTES:
            return _fail_result([_check(
                "bundle:size", False, "bundle exceeds cap")])
    except (TypeError, ValueError, RecursionError):
        return _fail_result([_check(
            "bundle:format", False, "not canonical JSON")])
    cp = bundle["checkpoint"]
    shape_errors = validate_checkpoint_shape(cp)
    checks.append(_check("checkpoint:shape", not shape_errors,
                         "; ".join(shape_errors) or "shape + hash ok"))
    if shape_errors:
        return _fail_result(checks)
    signed = cp["signer"] is not None
    signer_id = cp["signer"]["identity_id"] if signed else None
    signer_fp = cp["signer"]["fingerprint"] if signed else None
    signature_ok = False
    if signed:
        signature_ok = verify_checkpoint_signature(cp)
        checks.append(_check(
            "checkpoint:signature", signature_ok,
            f"signature verifies; claimed signer_id "
            f"{signer_id!r} (identity string asserted by the key, "
            f"fingerprint {signer_fp[:16]}…)"
            if signature_ok else "signature does not verify"))
    else:
        checks.append(_check(
            "checkpoint:signature", not require_signed,
            "UNSIGNED checkpoint: weaker, commits by nobody"
            + ("; signed required" if require_signed else "")))
    # Rotation statement internal validity (binding to a trusted
    # predecessor is checked under continuity below).
    if cp["signer_rotation"] is not None:
        ok = _rotation_signature_ok(cp)
        checks.append(_check(
            "checkpoint:rotation", ok,
            "rotation statement signature verifies"
            if ok else "rotation statement signature does not verify"))
    pinned = False
    if expected_fingerprint is not None:
        pinned = bool(signed and signature_ok
                      and _is_hash(expected_fingerprint)
                      and signer_fp == expected_fingerprint)
        checks.append(_check(
            "checkpoint:signer_pin", pinned,
            "signer matches pinned fingerprint" if pinned
            else "signer does not match pinned fingerprint"))
    # Embedded previous: linkage only, never trusted.
    embedded_prev = bundle["previous_checkpoint"]
    if embedded_prev is not None:
        e = validate_checkpoint_shape(embedded_prev)
        linked = not e \
            and embedded_prev["hash"] == cp["prev_checkpoint_hash"] \
            and embedded_prev["seq"] == cp["seq"] - 1
        embedded_sig_ok = not e and (
            embedded_prev["signer"] is None
            or verify_checkpoint_signature(embedded_prev))
        checks.append(_check(
            "checkpoint:embedded_prev",
            bool(linked and embedded_sig_ok),
            "; ".join(e) if e else
            "embedded previous checkpoint is the named predecessor "
            "(linkage only, NOT trusted for continuity/anchoring)"
            if linked and embedded_sig_ok else
            "embedded previous checkpoint does not link to this "
            "checkpoint or its signature does not verify"))
        if previous_checkpoint is not None \
                and isinstance(previous_checkpoint, dict) \
                and embedded_prev.get("hash") \
                != previous_checkpoint.get("hash"):
            checks.append(_check(
                "checkpoint:embedded_prev", False,
                "embedded previous checkpoint differs from the "
                "verifier-supplied trusted previous checkpoint"))
    # Trusted previous checkpoint (verifier-supplied only).
    prev = previous_checkpoint
    prev_signature_ok = False
    continuity_ok = False
    if prev is not None:
        e = validate_checkpoint_shape(prev)
        if e:
            checks.append(_check(
                "checkpoint:prev", False,
                f"trusted previous checkpoint invalid: {e}"))
            prev = None
    if prev is not None:
        chain_ok = cp["seq"] == prev["seq"] + 1 \
            and cp["prev_checkpoint_hash"] == prev["hash"]
        checks.append(_check(
            "checkpoint:chain", chain_ok,
            f"seq {prev['seq']} -> {cp['seq']}, prev hash linked"
            if chain_ok else
            "seq regression/gap or prev hash mismatch "
            "(replayed or forked checkpoint)"))
        if prev["signer"] is not None:
            prev_signature_ok = verify_checkpoint_signature(prev)
            checks.append(_check(
                "checkpoint:prev_signature", prev_signature_ok,
                "trusted previous checkpoint signature verifies"
                if prev_signature_ok else
                "trusted previous checkpoint signature does not "
                "verify"))
        else:
            checks.append(_warn(
                "checkpoint:prev_signature",
                "trusted previous checkpoint is unsigned; signer "
                "continuity cannot be established from it"))
        # Signer continuity.
        if signed and prev["signer"] is not None:
            if signer_fp == prev["signer"]["fingerprint"]:
                continuity_ok = prev_signature_ok and signature_ok
                checks.append(_check(
                    "checkpoint:signer_continuity", True,
                    "same signer fingerprint as trusted previous "
                    "checkpoint"))
                if cp["signer_rotation"] is not None:
                    checks.append(_check(
                        "checkpoint:signer_continuity", False,
                        "rotation proof present but signer did not "
                        "change"))
                    continuity_ok = False
            else:
                rotation = cp["signer_rotation"]
                rotation_ok = rotation is not None \
                    and rotation["prev_fingerprint"] \
                    == prev["signer"]["fingerprint"] \
                    and _rotation_signature_ok(cp)
                continuity_ok = bool(
                    rotation_ok and prev_signature_ok and signature_ok)
                checks.append(_check(
                    "checkpoint:signer_continuity", bool(rotation_ok),
                    "signer rotated with a valid rotation proof "
                    "from the previous signer" if rotation_ok else
                    "signer changed vs trusted previous checkpoint "
                    "without a valid rotation proof"))
        elif signed:
            checks.append(_warn(
                "checkpoint:signer_continuity",
                "previous checkpoint unsigned: signer continuity "
                "unproven"))
        else:
            checks.append(_warn(
                "checkpoint:signer_continuity",
                "checkpoint unsigned: signer continuity unproven"))
        # Timestamp sanity vs predecessor.
        cp_time = _parse_iso(cp["created_at"])
        prev_time = _parse_iso(prev["created_at"])
        checks.append(_check(
            "checkpoint:timestamp",
            prev_time <= cp_time <= prev_time + MAX_CHECKPOINT_GAP,
            f"created_at {prev['created_at']} -> "
            f"{cp['created_at']}"
            if prev_time <= cp_time
            <= prev_time + MAX_CHECKPOINT_GAP else
            "created_at precedes predecessor or jumps absurdly "
            "past it"))
        # Dropped stores: retirement record or FAIL.
        retired_by_name = {entry["store"]: entry
                           for entry in cp["retired_stores"]}
        for name in sorted(set(prev["stores"]) - set(cp["stores"])):
            entry = retired_by_name.get(name)
            prev_commit = prev["stores"][name]
            ok = entry is not None \
                and entry["prev_length"] == prev_commit["length"] \
                and entry["prev_head_hash"] \
                == prev_commit["head_hash"]
            checks.append(_check(
                f"store:{name}:retirement", bool(ok),
                "store retired by signed retirement record matching "
                "the trusted previous checkpoint" if ok else
                "store dropped vs trusted previous checkpoint "
                "without a matching signed retirement record"))
        for name in sorted(retired_by_name):
            if name not in prev["stores"]:
                checks.append(_check(
                    f"store:{name}:retirement", False,
                    "retirement record for a store absent from the "
                    "trusted previous checkpoint"))
    # Timestamp sanity vs verifier clock (always).
    cp_time = _parse_iso(cp["created_at"])
    if cp_time > datetime.now(timezone.utc) + MAX_FUTURE_SKEW:
        checks.append(_check(
            "checkpoint:timestamp", False,
            "created_at is absurdly in the future"))
    stores = bundle["stores"]
    if not isinstance(stores, dict) \
            or set(stores) != set(cp["stores"]):
        checks.append(_check(
            "bundle:stores", False,
            "bundle stores do not match checkpoint stores"))
        return _fail_result(checks, signed, signer_id, signer_fp)
    for name in sorted(cp["stores"]):
        commit, entry = cp["stores"][name], stores[name]
        prev_commit = prev["stores"].get(name) if prev else None
        if prev is not None and prev_commit is None:
            checks.append(_check(
                f"store:{name}:continuity", False,
                "store added vs trusted previous checkpoint "
                "(coverage may only shrink via retirement)"))
            continue
        if prev_commit is not None:
            monotonic = commit["length"] >= prev_commit["length"]
            checks.append(_check(
                f"store:{name}:monotonic", monotonic,
                f"length {prev_commit['length']} -> "
                f"{commit['length']}"
                if monotonic else
                "TRUNCATED vs trusted previous checkpoint"
                + (" (store now absent)" if commit["absent"]
                   else "")))
        if not isinstance(entry, dict) \
                or entry.get("mode") not in ("full", "proofs",
                                             "absent"):
            checks.append(_check(f"store:{name}", False,
                                 "unknown bundle mode"))
            continue
        if entry["mode"] == "absent":
            if set(entry) != {"mode"} or not commit["absent"]:
                checks.append(_check(
                    f"store:{name}:absent", False,
                    "absent entry does not match checkpoint commit"))
            else:
                checks.append(_check(
                    f"store:{name}:absent", True,
                    "store explicitly absent in checkpoint "
                    "coverage"))
            continue
        if commit["absent"]:
            checks.append(_check(
                f"store:{name}:absent", False,
                "checkpoint commits store absent but bundle "
                "supplies records/proofs"))
            continue
        if entry["mode"] == "full":
            if set(entry) != {"mode", "records"}:
                checks.append(_check(f"store:{name}", False,
                                     "full entry wrong shape"))
                continue
            records = entry["records"]
            errors = validate_records(records, name) \
                if isinstance(records, list) else ["not a list"]
            checks.append(_check(
                f"store:{name}:chain", not errors,
                "; ".join(errors[:3]) or "record chain recomputes"))
            if errors:
                continue
            actual = store_commit(records, name)
            checks.append(_check(
                f"store:{name}:commit", actual == commit,
                "length/head/root match checkpoint"
                if actual == commit else
                f"commit mismatch: bundle {actual} vs "
                f"checkpoint {commit}"))
            if prev_commit is not None and prev_commit["length"] > 0:
                prefix = records[:prev_commit["length"]]
                ok = len(prefix) == prev_commit["length"] \
                    and _commit_core(store_commit(prefix, name)) \
                    == _commit_core(prev_commit)
                checks.append(_check(
                    f"store:{name}:consistency", ok,
                    "previous head/root are an exact prefix"
                    if ok else
                    "prefix rewritten vs trusted previous "
                    "checkpoint"))
        else:
            if not set(entry) <= {"mode", "proofs",
                                  "consistency_proof"} \
                    or "proofs" not in entry:
                checks.append(_check(f"store:{name}", False,
                                     "proofs entry wrong shape"))
                continue
            proofs = entry["proofs"]
            if not isinstance(proofs, list) \
                    or len(proofs) > MAX_PROOFS:
                checks.append(_check(f"store:{name}:proofs", False,
                                     "proof list invalid/too large"))
                continue
            seen, ok_all, head_proven = set(), True, False
            for p in proofs:
                if not isinstance(p, dict) or set(p) != {
                        "index", "record_hash", "proof"} \
                        or type(p["index"]) is not int \
                        or p["index"] in seen \
                        or not verify_inclusion(
                            p.get("record_hash"), p.get("index"),
                            commit["length"], p.get("proof"),
                            commit["merkle_root"], name):
                    ok_all = False
                    break
                seen.add(p["index"])
                if p["index"] == commit["length"] - 1 \
                        and p["record_hash"] == commit["head_hash"]:
                    head_proven = True
            checks.append(_check(
                f"store:{name}:proofs", ok_all,
                f"{len(proofs)} inclusion proof(s) verify vs root"
                if ok_all else "an inclusion proof does not verify"))
            if commit["length"] == 0:
                checks.append(_check(
                    f"store:{name}:head", proofs == [],
                    "empty store: defined empty root, no proofs"
                    if proofs == [] else
                    "empty store must carry no proofs"))
            else:
                checks.append(_check(
                    f"store:{name}:head", head_proven,
                    "head record inclusion-proven against root"
                    if head_proven else
                    "no inclusion proof for the committed head "
                    "record (proofs mode must prove the head)"))
            if prev_commit is not None and prev_commit["length"] > 0:
                cproof = entry.get("consistency_proof")
                ok = isinstance(cproof, dict) \
                    and set(cproof) == {"first_length", "proof"} \
                    and type(cproof["first_length"]) is int \
                    and cproof["first_length"] \
                    == prev_commit["length"] \
                    and verify_consistency(
                        prev_commit["length"],
                        prev_commit["merkle_root"],
                        commit["length"], commit["merkle_root"],
                        cproof["proof"])
                checks.append(_check(
                    f"store:{name}:consistency", bool(ok),
                    "RFC 6962 consistency proof: previous tree is "
                    "an exact prefix" if ok else
                    "no valid consistency proof vs trusted "
                    "previous checkpoint"))
    # Phase 4 external anchor (audits c1bbc1f A4, 269a036 N1,
    # a3d4844 M1): on-chain anchored credit requires inclusion
    # established by the recognised SolanaAnchorProvider fetch
    # (genesis-identified cluster, transaction found in the
    # pinned key's history, signature re-verified there), and,
    # when the verifier states an expected genesis/cluster, a
    # match against THAT expectation. Record-asserted
    # cluster/genesis/status/slot fields are never trusted.
    # Evidence from an unrecognised provider proves only a
    # signature over the memo: PASS-SIGNED-MEMO, anchored
    # False, never described as on-chain. A record without an
    # explicit confirmed status, or without a cluster binding,
    # is never credited as anchored by default. With a pin and
    # a recognised provider the anchor is expected: missing,
    # mismatching, wrong-cluster, unconfirmed, or
    # provider-error anchors FAIL. A known non-external
    # provider (local file) presented against a pin FAILs.
    anchor_ok = False
    signed_memo_ok = False
    anchor_detail = None
    # Verifier expectation, validated up front: a malformed or
    # self-contradictory expectation fails closed rather than
    # silently matching nothing/everything.
    expected_genesis = expected_anchor_genesis_hash
    expected_cluster = expected_anchor_cluster
    expectation_error = None
    if expected_genesis is not None:
        try:
            raw = _b58decode(expected_genesis)
            if len(raw) != 32:
                raise ValueError
        except Exception:
            expectation_error = (
                "expected_anchor_genesis_hash is not canonical "
                "base58 for 32 bytes")
    if expected_cluster is not None and (
            not isinstance(expected_cluster, str)
            or expected_cluster not in
            set(_ANCHOR_CLUSTER_GENESIS)
            | {"custom-unidentified"}):
        expectation_error = (
            "expected_anchor_cluster must be a known cluster "
            "name or custom-unidentified")
    if expectation_error is None \
            and expected_genesis is not None \
            and expected_cluster is not None:
        known = _ANCHOR_GENESIS_CLUSTERS.get(expected_genesis)
        if known is not None and known != expected_cluster:
            expectation_error = (
                "expected_anchor_genesis_hash and "
                "expected_anchor_cluster contradict each other")
        if known is None and expected_cluster in \
                _ANCHOR_CLUSTER_GENESIS:
            expectation_error = (
                "expected_anchor_cluster is a known cluster "
                "but expected_anchor_genesis_hash is not its "
                "genesis hash")
    if expectation_error is not None:
        checks.append(_check(
            "checkpoint:onchain_anchor", False,
            expectation_error + "; refusing anchor credit "
            "against a malformed verifier expectation"))
    elif (expected_genesis is not None
            or expected_cluster is not None) \
            and expected_anchoring_pubkey is None:
        checks.append(_check(
            "checkpoint:onchain_anchor", False,
            "expected anchor genesis/cluster supplied without "
            "a pinned expected_anchoring_pubkey: the anchor "
            "check cannot run"))
    elif expected_anchoring_pubkey is not None \
            and anchor_provider is None:
        checks.append(_check(
            "checkpoint:onchain_anchor", False,
            "expected_anchoring_pubkey supplied without an "
            "anchor_provider: the on-chain check cannot run"))
    elif anchor_provider is not None:
        provider_pubkey = getattr(
            anchor_provider, "anchoring_pubkey_b58", None)
        provider_kind = getattr(
            anchor_provider, "anchor_kind", None)
        recognised = _recognised_solana_provider(anchor_provider)
        if expected_anchoring_pubkey is None:
            checks.append(_warn(
                "checkpoint:external_anchor",
                "anchor provider supplied without a pinned "
                "expected_anchoring_pubkey: no anchored credit "
                f"(provider kind {provider_kind or 'unidentified'}"
                + (", a local file is not external publication "
                   "and proves nothing against the operator"
                   if provider_kind == "local-file" else
                   "; provider-supplied identity is assertion, "
                   "not a trust anchor")
                + "). Pin the anchoring pubkey for anchored "
                  "credit."))
        elif not isinstance(expected_anchoring_pubkey, str) \
                or provider_pubkey != expected_anchoring_pubkey:
            checks.append(_check(
                "checkpoint:onchain_anchor", False,
                "anchor provider pubkey does not match the "
                "pinned anchoring pubkey; refusing its anchors"))
        elif provider_kind == "local-file" or (
                not recognised and getattr(
                    anchor_provider, "external_publication",
                    None) is not True):
            checks.append(_check(
                "checkpoint:onchain_anchor", False,
                f"anchor provider kind "
                f"{provider_kind or 'unidentified'} is not "
                "external publication; a local file or "
                "undeclared provider is never credited as an "
                "on-chain anchor"))
        else:
            record = None
            lookup_failed = False
            try:
                fetch_record = getattr(
                    anchor_provider, "fetch_record", None)
                if callable(fetch_record):
                    record = fetch_record(cp["seq"])
                else:
                    record = None
            except Exception as exc:
                lookup_failed = True
                checks.append(_check(
                    "checkpoint:onchain_anchor", False,
                    f"anchor lookup failed closed: "
                    f"{type(exc).__name__}: {exc}"))
            # S1: evidence is re-verified for recognised
            # providers too. A genuine recognised fetch always
            # carries evidence (signed message + memo); a
            # recognised-type record without verifiable
            # evidence is not a genuine fetch result and earns
            # no anchored credit below.
            evidence_payload = None
            if isinstance(record, dict):
                evidence_payload = _anchor_evidence_payload(
                    record, cp, signer_fp,
                    expected_anchoring_pubkey)
            if record is not None and not recognised \
                    and evidence_payload is None:
                # Self-declared external publication with no
                # evidence the verifier can check: assertion,
                # not anchor (N1). Labelled, never credited,
                # and never described as on-chain.
                checks.append(_warn(
                    "checkpoint:external_anchor",
                    "unrecognised anchor provider "
                    f"(kind {provider_kind or 'unidentified'}) "
                    "returned a record without verifiable "
                    "evidence (signed message + memo checked "
                    "against the pinned pubkey): "
                    "self-declared external publication earns "
                    "no anchored credit"))
            elif record is None and not lookup_failed:
                if recognised:
                    checks.append(_check(
                        "checkpoint:onchain_anchor", False,
                        f"no on-chain anchor for seq {cp['seq']} "
                        f"from pinned anchoring pubkey "
                        f"{expected_anchoring_pubkey}; an "
                        "expected anchor that is absent is FAIL, "
                        "never a plain PASS"))
                else:
                    checks.append(_warn(
                        "checkpoint:external_anchor",
                        "unrecognised anchor provider returned "
                        "no record and no verifiable evidence: "
                        "no anchored credit"))
            elif record is not None and not recognised:
                # M1: evidence proves a signature, not
                # inclusion. Credit exactly that, labelled,
                # and only when the memo's own genesis binding
                # does not contradict the verifier's expected
                # genesis/cluster. Record-asserted
                # status/slot/cluster are ignored.
                memo_genesis = evidence_payload.get(
                    "genesis_hash")
                want_genesis = expected_genesis or (
                    _ANCHOR_CLUSTER_GENESIS.get(
                        expected_cluster)
                    if expected_cluster else None)
                record_matches = \
                    record.get("seq") == cp["seq"] \
                    and record.get("checkpoint_hash") \
                    == cp["hash"] \
                    and record.get("signer_fingerprint") \
                    == signer_fp \
                    and record.get("anchoring_pubkey") \
                    == expected_anchoring_pubkey
                if not record_matches:
                    checks.append(_warn(
                        "checkpoint:external_anchor",
                        "signed-memo evidence does not match "
                        "this checkpoint/record identity "
                        "(seq/hash/signer/pubkey); no credit"))
                elif want_genesis is not None \
                        and memo_genesis != want_genesis:
                    checks.append(_warn(
                        "checkpoint:external_anchor",
                        "signed memo is bound to genesis "
                        f"{memo_genesis or 'none (legacy v1)'}"
                        ", not the verifier-expected genesis "
                        f"{want_genesis} (cluster "
                        f"{expected_cluster or _ANCHOR_GENESIS_CLUSTERS.get(want_genesis)}"
                        "); a signed memo for another cluster "
                        "earns no credit for the claimed "
                        "cluster, and inclusion was not proven "
                        "in any case"))
                else:
                    signed_memo_ok = True
                    checks.append(_warn(
                        "checkpoint:signed_memo",
                        "signed-memo evidence verified: the "
                        "pinned anchoring key signed the exact "
                        f"anchor memo for seq {cp['seq']} "
                        f"(memo genesis "
                        f"{memo_genesis or 'none (legacy v1, no cluster binding)'}"
                        "). This proves a signature only -- "
                        "NOT on-chain inclusion, confirmation, "
                        "slot, or cluster; the transaction may "
                        "never have been submitted. Anchored "
                        "credit requires the recognised Solana "
                        "provider fetch."))
            elif record is not None:
                # Recognised provider: inclusion via its fetch.
                # Cluster/genesis come from the provider's
                # genesis identification, cross-checked against
                # the record and the verifier expectation --
                # never from record assertion alone.
                provider_genesis = getattr(
                    anchor_provider, "genesis_hash", None)
                provider_cluster = getattr(
                    anchor_provider, "cluster", None)
                provider_source = getattr(
                    anchor_provider, "cluster_source", None)
                genesis_ok = isinstance(provider_genesis, str) \
                    and record.get("genesis_hash") \
                    == provider_genesis
                if expected_genesis is not None:
                    genesis_ok = genesis_ok and \
                        provider_genesis == expected_genesis
                cluster_ok = isinstance(provider_cluster, str) \
                    and record.get("cluster") == provider_cluster
                if expected_cluster is not None:
                    cluster_ok = cluster_ok and \
                        provider_cluster == expected_cluster
                    # A declared-not-verified cluster label
                    # cannot satisfy a known-cluster
                    # expectation; only genesis identification
                    # (or an explicit expected genesis match
                    # above) can.
                    if expected_cluster in \
                            _ANCHOR_CLUSTER_GENESIS \
                            and provider_source \
                            != "genesis-hash" \
                            and expected_genesis is None:
                        cluster_ok = False
                # S1: anchored credit additionally requires
                # record-carried evidence re-verified by THIS
                # verifier (anchoring-key signature over the
                # message, memo inside it, seq/hash/signer
                # binding), and the memo's own genesis binding
                # must agree with the provider-identified
                # genesis (v2) or be the labelled legacy v1
                # shape. Inclusion/slot still come from the
                # recognised fetch; evidence stops a fabricated
                # record (e.g. a monkeypatched fetch_record on a
                # real instance) from inventing an anchor
                # without the anchoring key's signature.
                memo_genesis = evidence_payload.get(
                    "genesis_hash") \
                    if evidence_payload is not None else None
                binding = record.get("cluster_binding")
                evidence_ok = evidence_payload is not None and (
                    (binding == "genesis-bound"
                     and memo_genesis is not None
                     and memo_genesis == provider_genesis)
                    or (binding == "legacy-unbound"
                        and memo_genesis is None))
                record_ok = isinstance(record, dict) \
                    and record.get("seq") == cp["seq"] \
                    and record.get("checkpoint_hash") == cp["hash"] \
                    and record.get("signer_fingerprint") == signer_fp \
                    and record.get("anchoring_pubkey") \
                    == expected_anchoring_pubkey \
                    and record.get("status") == "anchored" \
                    and binding in (
                        "genesis-bound", "legacy-unbound") \
                    and genesis_ok and cluster_ok and evidence_ok
                anchor_ok = bool(record_ok)
                if record_ok:
                    anchor_detail = (
                        "on-chain anchor matches checkpoint hash "
                        f"for seq {cp['seq']} (cluster "
                        f"{provider_cluster}, cluster source "
                        f"{provider_source}, genesis "
                        f"{provider_genesis}, tx "
                        f"{record.get('tx_signature')}, slot "
                        f"{record.get('slot')}"
                        + (", legacy v1 memo without cluster "
                           "binding; cluster identified by the "
                           "endpoint genesis hash"
                           if binding == "legacy-unbound" else
                           f", cluster binding {binding}")
                        + "); anchoring-key signature/memo "
                          "re-verified locally, inclusion and "
                          "slot per the recognised provider "
                          "fetch of RPC history; record truth "
                          "not proven")
                checks.append(_check(
                    "checkpoint:onchain_anchor", anchor_ok,
                    anchor_detail or
                    "anchor does not match this checkpoint or "
                    "the verifier-expected genesis/cluster "
                    "(seq/hash/signer/pubkey/explicit-anchored-"
                    "status/cluster-binding/genesis/cluster/"
                    "re-verified-evidence mismatch; a genuine "
                    "recognised fetch always carries evidence); "
                    "a replaced checkpoint or a wrong-cluster "
                    "anchor is exactly what the anchor check "
                    "exists to catch"))
    failed = any(c["status"] == "fail" for c in checks)
    anchored = bool(
        signed and signature_ok and not failed and (
            continuity_ok or anchor_ok
            or (pinned and (cp["seq"] == 1 or prev is not None))))
    if failed:
        status = "FAIL"
    elif anchored:
        status = "PASS"
    elif signed_memo_ok:
        # M1: signature proven, inclusion not. Distinct
        # non-success status, anchored stays False.
        status = "PASS-SIGNED-MEMO"
    else:
        status = "PASS-UNANCHORED"
        reasons = []
        if not signed:
            reasons.append("checkpoint is unsigned")
        elif expected_fingerprint is None and prev is None:
            reasons.append(
                "signer fingerprint not pinned and no trusted "
                "previous checkpoint supplied; claimed signer_id "
                "is unverified")
        if cp["seq"] > 1 and prev is None:
            reasons.append(
                "seq > 1 without a verifier-supplied trusted "
                "previous checkpoint (replay/fork not excluded)")
        if prev is not None and not continuity_ok and not pinned:
            reasons.append(
                "signer continuity vs trusted previous checkpoint "
                "unproven and signer not pinned")
        if anchor_provider is not None \
                and expected_anchoring_pubkey is None:
            reasons.append(
                "anchor provider supplied without a pinned "
                "anchoring pubkey earns no anchored credit")
        elif anchor_provider is not None and not anchor_ok:
            reasons.append(
                "anchor provider earned no anchored credit "
                "(unrecognised type; evidence, if any, proves "
                "a signed memo only, not on-chain inclusion)")
        checks.append(_warn(
            "checkpoint:anchor",
            "UNANCHORED: " + "; ".join(reasons or
                                        ["no trust anchor"])
            + ". Pin the signer fingerprint and/or supply a "
              "trusted previous checkpoint for a plain PASS."))
    if anchored:
        checks.append(_check(
            "checkpoint:anchor", True,
            "anchored by " + (
                "signer continuity vs trusted previous checkpoint"
                if continuity_ok else
                "on-chain anchor from pinned anchoring pubkey"
                if anchor_ok and not pinned else
                "pinned signer fingerprint")))
    return {"status": status, "signed": signed,
            "anchored": anchored,
            "signed_memo": bool(signed_memo_ok and not failed),
            "signer_id": signer_id,
            "signer_fingerprint": signer_fp, "checks": checks}


# ------------------------------------------------------------ persistence
def _guard_export_path(path: Path) -> Path:
    path = Path(path)
    parent = path.parent
    if parent.is_symlink() or not parent.is_dir():
        raise ValueError("bundle parent must be a real directory")
    if path.is_symlink():
        raise ValueError("refusing to write bundle through a symlink")
    if ".." in path.parts:
        raise ValueError("bundle path must not contain ..")
    return path


def export_bundle(bundle: dict, path: str | Path) -> Path:
    path = _guard_export_path(Path(path))
    structure_error = _json_structure_error(bundle)
    if structure_error:
        raise ValueError(f"bundle {structure_error}")
    data = canonical(bundle).encode("utf-8")
    if len(data) > MAX_BUNDLE_BYTES:
        raise ValueError("bundle exceeds size cap")
    fd, tmp = tempfile.mkstemp(dir=str(path.parent),
                               prefix=".bundle-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return path


def _strict_json_clean(data: bytes, what: str):
    try:
        return strict_json(data)
    except RecursionError:
        raise ValueError(f"{what} nested too deeply") from None


def load_bundle(path: str | Path) -> dict:
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError("bundle path must be a real file (symlink refused)")
    data = path.read_bytes()
    if len(data) > MAX_BUNDLE_BYTES:
        raise ValueError("bundle exceeds size cap")
    bundle = _strict_json_clean(data, "bundle")
    if not isinstance(bundle, dict):
        raise ValueError("bundle must be a JSON object")
    structure_error = _json_structure_error(bundle)
    if structure_error:
        raise ValueError(f"bundle {structure_error}")
    return bundle


def load_checkpoint(path: str | Path) -> dict:
    """Load a checkpoint JSON file strictly (audit eca06e3 N3):
    duplicate keys, non-JSON constants, and absurd nesting are
    ValueError, never last-wins or an uncaught RecursionError.
    Shape itself is the verifier's job, so a well-formed-JSON but
    wrong-shape checkpoint loads and verify_bundle FAILs it."""
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError(
            "checkpoint path must be a real file (symlink refused)")
    data = path.read_bytes()
    if len(data) > MAX_BUNDLE_BYTES:
        raise ValueError("checkpoint exceeds size cap")
    checkpoint = _strict_json_clean(data, "checkpoint")
    structure_error = _json_structure_error(checkpoint)
    if structure_error:
        raise ValueError(f"checkpoint {structure_error}")
    return checkpoint


def load_jsonl_records(path: str | Path) -> list[dict]:
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"store path must be a real file: {path}")
    records = []
    for line in path.read_bytes().splitlines():
        if line.strip():
            records.append(_strict_json_clean(line, "store record"))
            if len(records) > MAX_RECORDS_PER_STORE:
                raise ValueError(f"store {path}: too many records")
    errors = validate_records(records, path.name)
    if errors:
        raise ValueError(f"invalid store {path}: {errors[:3]}")
    return records


# Well-known store files in a workspace dir. Known-but-missing files
# are committed as explicit absent markers, never silently skipped;
# present-but-invalid files (and symlinks anywhere on the path) fail
# closed.
WORKSPACE_STORES = {
    "receipts": "receipts.jsonl",
    "memory": "memory.jsonl",
    "planning": "plans.jsonl",
    "identity": "identities.jsonl",
    "skill_receipts": "skills/receipts.jsonl",
    "working_memory": "working_memory.jsonl",
    "calibration": "calibration.jsonl",
}
KNOWN_WORKSPACE_STORES = tuple(WORKSPACE_STORES) + ("cycles",)


def _guard_workspace_path(root: Path, rel: str) -> Path:
    path = root
    for part in Path(rel).parts:
        path = path / part
        if path.is_symlink():
            raise ValueError(
                f"workspace store path contains a symlink: {path}")
    return path


def collect_workspace_stores(
        root: str | Path, *,
        expected_stores=None) -> dict[str, list[dict] | None]:
    """Collect known stores under ``root``. Every expected store is
    present in the result: records when the file exists, ``None``
    (absent marker) when it does not. ``expected_stores`` defaults
    to all known stores; pass an explicit subset only when the
    workspace legitimately has no such store. Raises when no
    expected store exists at all."""
    root = Path(root)
    if root.is_symlink() or not root.is_dir():
        raise ValueError("workspace root must be a real directory")
    if expected_stores is None:
        expected = list(KNOWN_WORKSPACE_STORES)
    else:
        expected = list(expected_stores)
        unknown = [name for name in expected
                   if name not in KNOWN_WORKSPACE_STORES]
        if unknown:
            raise ValueError(f"unknown expected stores: {unknown}")
        if len(set(expected)) != len(expected) or not expected:
            raise ValueError(
                "expected_stores must be non-empty without duplicates")
    stores: dict[str, list[dict] | None] = {}
    for name in expected:
        if name == "cycles":
            stores[name] = _collect_cycles(root)
            continue
        path = _guard_workspace_path(root, WORKSPACE_STORES[name])
        stores[name] = load_jsonl_records(path) \
            if path.exists() else None
    if all(records is None for records in stores.values()):
        raise ValueError(f"no known stores found under {root}")
    return stores


def _collect_cycles(root: Path) -> list[dict] | None:
    cycles_dir = _guard_workspace_path(root, "skills/cycles")
    if not cycles_dir.exists():
        return None
    if not cycles_dir.is_dir():
        raise ValueError("skills/cycles must be a directory")
    records = []
    for artifact_path in sorted(cycles_dir.glob("*.json")):
        if artifact_path.is_symlink():
            raise ValueError("cycle artifact symlink refused")
        artifact = _strict_json_clean(
            artifact_path.read_bytes(), "cycle artifact")
        receipt = artifact.get("receipt") \
            if isinstance(artifact, dict) else None
        if not isinstance(receipt, dict):
            raise ValueError(
                f"cycle artifact {artifact_path.name} has no receipt")
        records.append(receipt)
    records.sort(key=lambda r: r.get("seq", 0)
                 if type(r.get("seq")) is int else 0)
    errors = validate_records(records, "cycles")
    if errors:
        raise ValueError(f"invalid cycles store: {errors[:3]}")
    return records


def checkpoint_workspace(root: str | Path, *, seq: int,
                         prev_checkpoint: dict | None = None,
                         signer_keypair: KeyPair | None = None,
                         signer_id: str | None = None,
                         identity_registry=None,
                         expected_registry_anchor=None,
                         expected_genesis_fingerprint: str | None = None,
                         accept_unanchored_identity: bool = False,
                         expected_stores=None,
                         retire_stores=(),
                         rotation_prev_keypair: KeyPair | None = None,
                         created_at: str | None = None
                         ) -> tuple[dict, dict]:
    """One call: collect every expected store in a workspace dir
    (absent markers for missing known stores) and checkpoint them
    together. Returns (checkpoint, stores)."""
    stores = collect_workspace_stores(
        root, expected_stores=expected_stores)
    cp = create_checkpoint(
        stores, seq=seq, prev_checkpoint=prev_checkpoint,
        signer_keypair=signer_keypair, signer_id=signer_id,
        identity_registry=identity_registry,
        expected_registry_anchor=expected_registry_anchor,
        expected_genesis_fingerprint=expected_genesis_fingerprint,
        accept_unanchored_identity=accept_unanchored_identity,
        retire_stores=retire_stores,
        rotation_prev_keypair=rotation_prev_keypair,
        created_at=created_at)
    return cp, stores


# ------------------------------------------------------- anchoring (stub)
class AnchorProvider(Protocol):
    """Phase 4 interface. publish() anchors a checkpoint hash
    externally; fetch() returns the anchored hash for a seq, or
    None. The checkpoint hash is the exact value published -- the
    ledger itself never moves on-chain and stays chain-agnostic.
    Implementations: LocalFileAnchorProvider (below, NOT external
    publication) and solana_anchor.SolanaAnchorProvider (Solana
    memo, devnet by default)."""

    def publish(self, checkpoint: dict) -> str: ...
    def fetch(self, seq: int) -> str | None: ...


class LocalFileAnchorProvider:
    """A local append-only file of {seq, checkpoint_hash}. It is
    NOT external publication -- it proves nothing against the
    operator -- it exists so the interface and call sites are
    real. ``external_publication = False`` is machine-readable
    so verify_bundle can never credit it as an on-chain anchor
    (audit c1bbc1f A4). Malformed content fails closed with
    ValueError rather than being skipped or leaking a JSON
    parse error."""

    anchor_kind = "local-file"
    external_publication = False

    def __init__(self, path: str | Path):
        self.path = Path(path)

    def _guard_path(self) -> None:
        if self.path.parent.is_symlink():
            raise ValueError("anchor parent is a symlink")
        if self.path.is_symlink():
            raise ValueError("anchor file symlink refused")

    def publish(self, checkpoint: dict) -> str:
        errors = validate_checkpoint_shape(checkpoint)
        if errors:
            raise ValueError(f"invalid checkpoint: {errors}")
        self._guard_path()
        if not self.path.parent.is_dir():
            raise ValueError("anchor parent must be a real directory")
        # Check-then-append under the cross-process store lock:
        # two publishers of the same seq with different hashes
        # cannot both pass the existing-check and append
        # conflicting anchors; the loser fails loudly (C2 class).
        with store_lock(self.path, label="local anchor"):
            return self._publish_locked(checkpoint)

    def _publish_locked(self, checkpoint: dict) -> str:
        self._guard_path()
        existing = self.fetch(checkpoint["seq"])
        if existing is not None and existing != checkpoint["hash"]:
            raise ValueError(
                "conflicting anchor for this seq already published")
        if existing is None:
            flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            fd = os.open(self.path, flags, 0o644)
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(canonical({
                    "seq": checkpoint["seq"],
                    "checkpoint_hash": checkpoint["hash"]}) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            dir_fd = os.open(self.path.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        return checkpoint["hash"]

    def fetch(self, seq: int) -> str | None:
        if type(seq) is not int or seq < 1:
            raise ValueError("anchor seq must be a positive int")
        self._guard_path()
        if not self.path.exists():
            return None
        if not self.path.is_file():
            raise ValueError("anchor path must be a real file")
        found = None
        for line in self.path.read_bytes().splitlines():
            if not line.strip():
                continue
            try:
                entry = strict_json(line)
            except (ValueError, RecursionError) as exc:
                raise ValueError(
                    f"malformed anchor line: {exc}") from None
            if not isinstance(entry, dict) or set(entry) != {
                    "seq", "checkpoint_hash"} \
                    or type(entry["seq"]) is not int \
                    or entry["seq"] < 1 \
                    or not _is_hash(entry["checkpoint_hash"]):
                raise ValueError(f"malformed anchor entry: {entry!r}")
            if entry["seq"] == seq:
                if found is not None \
                        and found != entry["checkpoint_hash"]:
                    raise ValueError(
                        "conflicting anchors for this seq in file")
                found = entry["checkpoint_hash"]
        return found
