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
``{store_name: (length, head_hash, merkle_root)}`` plus a timestamp, a
sequence number, and the previous checkpoint's hash (checkpoints are
themselves hash-chained). A proof bundle packages a checkpoint with
either the full records (small stores) or Merkle inclusion proofs
(specified records), so an independent verifier holding ONLY the
bundle -- plus optionally a signer fingerprint it already trusts and/or
a previous checkpoint -- can recompute everything: checkpoint hash and
signature, checkpoint chain, each store chain to its committed
head/length/root, inclusion proofs, and no truncation or rewrite
relative to the previous checkpoint.

Merkle tree (deterministic, domain-separated):
  leaf(record_hash) = sha256("super-zyel/merkle/leaf/v1\\0" || hash_bytes)
  node(left, right) = sha256("super-zyel/merkle/node/v1\\0" || left || right)
  empty root        = sha256("super-zyel/merkle/empty/v1")
Odd levels duplicate the last node (documented, deterministic).
Consistency between checkpoints: in full mode the verifier replays
the prefix and checks its head and root against the previous
checkpoint exactly. In proofs mode the bundle carries an inclusion
proof for the previous head record at its original index in the new
tree; because a chain head commits to its whole history, retaining
that exact record at that exact index proves the prefix was not
truncated or rewritten (intermediate records are not individually
proven in proofs mode -- that is what full mode is for).

Chain-agnostic anchoring (phase 4, NOT implemented here): a
checkpoint's ``hash`` is the exact 32-byte value a future anchoring
provider (e.g. Solana) would publish. ``AnchorProvider`` is the
protocol; only ``LocalFileAnchorProvider`` exists. No blockchain code
lives in this module.

Honest limits: a checkpoint proves consistency with committed heads,
never the truth of the records (producer authenticity, H4, is
unchanged). Signing proves who committed to these heads, assuming key
custody. Without external publication (phase 4) an operator can
withhold or wholesale-replace a checkpoint; the verifier catches
inconsistency against a checkpoint/fingerprint it already trusts, and
nothing more. An unsigned checkpoint is explicitly weaker: it is a
self-consistent statement by nobody in particular.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Protocol

from .gate import strict_json
from .identity import (KeyPair, ed25519_verify, fingerprint as _fp)
from .schema import GENESIS, canonical, now_iso, sha256_hex

CHECKPOINT_FORMAT = "super-zyel/checkpoint v1"
BUNDLE_FORMAT = "super-zyel/proof-bundle v1"
CTX_CHECKPOINT = "super-zyel/checkpoint/v1"
MAX_STORES = 64
MAX_RECORDS_PER_STORE = 100_000
MAX_BUNDLE_BYTES = 64 * 1024 * 1024
MAX_PROOFS = 10_000
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_STORE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")
_LEAF_DOMAIN = b"super-zyel/merkle/leaf/v1\x00"
_NODE_DOMAIN = b"super-zyel/merkle/node/v1\x00"
_EMPTY_ROOT = hashlib.sha256(b"super-zyel/merkle/empty/v1").hexdigest()


# ---------------------------------------------------------------- merkle
def _leaf(record_hash: str) -> bytes:
    return hashlib.sha256(
        _LEAF_DOMAIN + bytes.fromhex(record_hash)).digest()


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(_NODE_DOMAIN + left + right).digest()


def merkle_root(record_hashes: list[str]) -> str:
    if not record_hashes:
        return _EMPTY_ROOT
    level = [_leaf(h) for h in record_hashes]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [_node(level[i], level[i + 1])
                 for i in range(0, len(level), 2)]
    return level[0].hex()


def inclusion_proof(record_hashes: list[str], index: int) -> list[dict]:
    """Sibling path proving record_hashes[index] is in the tree."""
    if type(index) is not int or not 0 <= index < len(record_hashes):
        raise ValueError("inclusion proof index out of range")
    level = [_leaf(h) for h in record_hashes]
    proof, idx = [], index
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        sibling = idx ^ 1
        proof.append({"side": "left" if sibling < idx else "right",
                      "hash": level[sibling].hex()})
        level = [_node(level[i], level[i + 1])
                 for i in range(0, len(level), 2)]
        idx //= 2
    return proof


def verify_inclusion(record_hash: str, index: int, length: int,
                     proof, root: str) -> bool:
    if not isinstance(record_hash, str) or not _HASH_RE.match(record_hash):
        return False
    if type(index) is not int or type(length) is not int \
            or not 0 <= index < length:
        return False
    if not isinstance(root, str) or not _HASH_RE.match(root):
        return False
    if not isinstance(proof, list) or len(proof) > 64:
        return False
    # Expected proof depth for this length (duplicate-last tree).
    depth, n = 0, length
    while n > 1:
        depth += 1
        n = (n + 1) // 2
    if len(proof) != depth:
        return False
    node, idx = _leaf(record_hash), index
    for step in proof:
        if not isinstance(step, dict) or set(step) != {"side", "hash"}:
            return False
        if not isinstance(step["hash"], str) \
                or not _HASH_RE.match(step["hash"]):
            return False
        expected_side = "left" if idx % 2 else "right"
        if step["side"] != expected_side:
            return False
        sibling = bytes.fromhex(step["hash"])
        node = _node(sibling, node) if step["side"] == "left" \
            else _node(node, sibling)
        idx //= 2
    return node.hex() == root


# ------------------------------------------------------------- validation
def _is_hash(v) -> bool:
    return isinstance(v, str) and bool(_HASH_RE.match(v))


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
        except (TypeError, ValueError):
            errors.append(f"{store_name}[{i}]: not canonical JSON")
            continue
        if recomputed != rec["hash"]:
            errors.append(f"{store_name}[{i}]: hash does not recompute")
        prev = rec["hash"]
    return errors


def store_commit(records: list[dict]) -> dict:
    hashes = [r["hash"] for r in records]
    return {"length": len(records),
            "head_hash": hashes[-1] if hashes else GENESIS,
            "merkle_root": merkle_root(hashes)}


def _validate_commit(name, commit) -> list[str]:
    if not isinstance(commit, dict) or set(commit) != {
            "length", "head_hash", "merkle_root"}:
        return [f"store {name}: commit has wrong shape"]
    errors = []
    if type(commit["length"]) is not int or commit["length"] < 0 \
            or commit["length"] > MAX_RECORDS_PER_STORE:
        errors.append(f"store {name}: length invalid")
    if not _is_hash(commit["head_hash"]):
        errors.append(f"store {name}: head_hash malformed")
    if not _is_hash(commit["merkle_root"]):
        errors.append(f"store {name}: merkle_root malformed")
    if commit["length"] == 0 and commit["head_hash"] != GENESIS:
        errors.append(f"store {name}: empty store head must be genesis")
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


def create_checkpoint(stores: dict[str, list[dict]], *, seq: int,
                      prev_checkpoint: dict | None = None,
                      signer_keypair: KeyPair | None = None,
                      signer_id: str | None = None,
                      identity_registry=None,
                      created_at: str | None = None) -> dict:
    """Commit to store heads. Signed when a keypair is supplied;
    when an identity registry is supplied the signer must be a
    registered identity whose current key matches and who holds the
    checkpoint_sign scope (directly or by delegation is NOT accepted
    here: checkpoint signing is a direct-scope act, documented)."""
    if not isinstance(stores, dict) or not stores \
            or len(stores) > MAX_STORES:
        raise ValueError("stores must be a non-empty dict within caps")
    if type(seq) is not int or seq < 1:
        raise ValueError("checkpoint seq must be a positive int")
    prev_hash = GENESIS
    if prev_checkpoint is not None:
        errors = validate_checkpoint_shape(prev_checkpoint)
        if errors:
            raise ValueError(f"invalid prev checkpoint: {errors}")
        if seq != prev_checkpoint["seq"] + 1:
            raise ValueError(
                "checkpoint seq must be prev seq + 1 (no gaps, "
                "no regression)")
        prev_hash = prev_checkpoint["hash"]
    elif seq != 1:
        raise ValueError("first checkpoint must have seq 1")
    commits = {}
    for name, records in stores.items():
        if not isinstance(name, str) or not _STORE_NAME_RE.match(name) \
                or ".." in name:
            raise ValueError(f"invalid store name: {name!r}")
        errors = validate_records(records, name)
        if errors:
            raise ValueError(
                f"refusing to checkpoint invalid store: {errors[:3]}")
        commits[name] = store_commit(records)
    signer = None
    if signer_keypair is not None:
        if not isinstance(signer_keypair, KeyPair):
            raise ValueError("signer_keypair must be a KeyPair")
        if not isinstance(signer_id, str) or not signer_id:
            raise ValueError("signer_id required when signing")
        fp = signer_keypair.fingerprint
        if identity_registry is not None:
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
    cp = {"format": CHECKPOINT_FORMAT, "seq": seq,
          "prev_checkpoint_hash": prev_hash,
          "created_at": created_at or now_iso(),
          "stores": commits, "signer": signer, "signature": None}
    cp["hash"] = checkpoint_hash(cp)
    if signer_keypair is not None:
        cp["signature"] = signer_keypair.sign(_signing_bytes(cp)).hex()
    return cp


def validate_checkpoint_shape(cp) -> list[str]:
    if not isinstance(cp, dict) or set(cp) != {
            "format", "seq", "prev_checkpoint_hash", "created_at",
            "stores", "signer", "signature", "hash"}:
        return ["checkpoint has wrong shape"]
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
    else:
        from .identity import _parse_iso
        if _parse_iso(cp["created_at"]) is None:
            errors.append("created_at is not ISO-8601 with timezone")
    if not isinstance(cp["stores"], dict) or not cp["stores"] \
            or len(cp["stores"]) > MAX_STORES:
        errors.append("stores must be a non-empty dict within caps")
    else:
        for name, commit in cp["stores"].items():
            if not isinstance(name, str) \
                    or not _STORE_NAME_RE.match(name) or ".." in name:
                errors.append(f"invalid store name {name!r}")
            errors.extend(_validate_commit(name, commit))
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
        if not isinstance(pk, str) or not re.match(r"^[0-9a-f]{64}$", pk):
            errors.append("signer public_key malformed")
        elif _fp(bytes.fromhex(pk)) != signer["fingerprint"]:
            errors.append("signer fingerprint does not match public_key")
        if not isinstance(cp["signature"], str) \
                or not re.match(r"^[0-9a-f]{128}$", cp["signature"]):
            errors.append("signature malformed")
    if not _is_hash(cp["hash"]):
        errors.append("hash malformed")
    elif not errors:
        try:
            if checkpoint_hash(cp) != cp["hash"]:
                errors.append("checkpoint hash does not recompute")
        except (TypeError, ValueError):
            errors.append("checkpoint is not canonical JSON")
    return errors


def verify_checkpoint_signature(cp: dict) -> bool:
    if cp.get("signer") is None or cp.get("signature") is None:
        return False
    try:
        return ed25519_verify(
            bytes.fromhex(cp["signer"]["public_key"]),
            _signing_bytes(cp), bytes.fromhex(cp["signature"]))
    except (ValueError, TypeError):
        return False


# ----------------------------------------------------------------- bundle
def build_bundle(checkpoint: dict, stores: dict[str, list[dict]], *,
                 previous_checkpoint: dict | None = None,
                 proof_indices: dict[str, list[int]] | None = None
                 ) -> dict:
    """Package a checkpoint with full records, or with Merkle
    inclusion proofs for the named indices per store (proofs mode
    for a store iff it appears in proof_indices)."""
    errors = validate_checkpoint_shape(checkpoint)
    if errors:
        raise ValueError(f"invalid checkpoint: {errors}")
    if set(stores) != set(checkpoint["stores"]):
        raise ValueError(
            "bundle stores must match checkpoint stores exactly")
    proof_indices = proof_indices or {}
    if not set(proof_indices) <= set(stores):
        raise ValueError("proof_indices names an unknown store")
    out_stores = {}
    for name, records in stores.items():
        errors = validate_records(records, name)
        if errors:
            raise ValueError(f"invalid store {name}: {errors[:3]}")
        if store_commit(records) != checkpoint["stores"][name]:
            raise ValueError(
                f"store {name} does not match checkpoint commit")
        if name in proof_indices:
            hashes = [r["hash"] for r in records]
            proofs = []
            for index in proof_indices[name]:
                proofs.append({
                    "index": index, "record_hash": hashes[index],
                    "proof": inclusion_proof(hashes, index)})
            entry = {"mode": "proofs", "proofs": proofs}
            if previous_checkpoint is not None:
                prev_commit = previous_checkpoint["stores"].get(name)
                if prev_commit and prev_commit["length"] > 0:
                    idx = prev_commit["length"] - 1
                    entry["consistency_proof"] = {
                        "index": idx,
                        "record_hash": prev_commit["head_hash"],
                        "proof": inclusion_proof(hashes, idx)}
            out_stores[name] = entry
        else:
            out_stores[name] = {"mode": "full",
                                "records": json.loads(json.dumps(records))}
    bundle = {"format": BUNDLE_FORMAT, "checkpoint": checkpoint,
              "previous_checkpoint": previous_checkpoint,
              "stores": out_stores}
    if len(canonical(bundle).encode("utf-8")) > MAX_BUNDLE_BYTES:
        raise ValueError("bundle exceeds size cap")
    return bundle


def _check(name, ok, detail):
    return {"name": name, "status": "pass" if ok else "fail",
            "detail": detail}


def verify_bundle(bundle, *, expected_fingerprint: str | None = None,
                  previous_checkpoint: dict | None = None,
                  require_signed: bool = False) -> dict:
    """Independent verification from the bundle alone. Returns
    {status: PASS|FAIL, signed: bool, checks: [...]}. A previous
    checkpoint supplied by the VERIFIER (trusted) takes precedence
    over one embedded in the bundle; an embedded one is only checked
    for internal linkage, never trusted for truncation."""
    checks = []
    if not isinstance(bundle, dict) or set(bundle) != {
            "format", "checkpoint", "previous_checkpoint", "stores"} \
            or bundle.get("format") != BUNDLE_FORMAT:
        return {"status": "FAIL", "signed": False,
                "checks": [_check("bundle:format", False,
                                  "wrong bundle shape/format")]}
    try:
        if len(canonical(bundle).encode("utf-8")) > MAX_BUNDLE_BYTES:
            return {"status": "FAIL", "signed": False, "checks": [
                _check("bundle:size", False, "bundle exceeds cap")]}
    except (TypeError, ValueError):
        return {"status": "FAIL", "signed": False, "checks": [
            _check("bundle:format", False, "not canonical JSON")]}
    cp = bundle["checkpoint"]
    shape_errors = validate_checkpoint_shape(cp)
    checks.append(_check("checkpoint:shape", not shape_errors,
                         "; ".join(shape_errors) or "shape + hash ok"))
    if shape_errors:
        return {"status": "FAIL", "signed": False, "checks": checks}
    signed = cp["signer"] is not None
    if signed:
        ok = verify_checkpoint_signature(cp)
        checks.append(_check(
            "checkpoint:signature", ok,
            f"signed by {cp['signer']['identity_id']} "
            f"({cp['signer']['fingerprint'][:16]}…)"
            if ok else "signature does not verify"))
    else:
        checks.append(_check(
            "checkpoint:signature", not require_signed,
            "UNSIGNED checkpoint: weaker, commits by nobody"
            + ("; signed required" if require_signed else "")))
    if expected_fingerprint is not None:
        ok = signed and cp["signer"]["fingerprint"] \
            == expected_fingerprint
        checks.append(_check(
            "checkpoint:signer_pin", ok,
            "signer matches pinned fingerprint" if ok
            else "signer does not match pinned fingerprint"))
    prev = previous_checkpoint
    embedded_prev = bundle["previous_checkpoint"]
    if embedded_prev is not None:
        e = validate_checkpoint_shape(embedded_prev)
        checks.append(_check(
            "checkpoint:embedded_prev", not e,
            "; ".join(e) or "embedded previous checkpoint well-formed"))
        if prev is None:
            prev = embedded_prev
    if prev is not None:
        e = validate_checkpoint_shape(prev)
        if e:
            checks.append(_check("checkpoint:prev", False,
                                 f"previous checkpoint invalid: {e}"))
            prev = None
    if prev is not None:
        checks.append(_check(
            "checkpoint:chain",
            cp["seq"] == prev["seq"] + 1
            and cp["prev_checkpoint_hash"] == prev["hash"],
            f"seq {prev['seq']} -> {cp['seq']}, prev hash linked"
            if cp["seq"] == prev["seq"] + 1
            and cp["prev_checkpoint_hash"] == prev["hash"]
            else "seq regression/gap or prev hash mismatch "
                 "(replayed or forked checkpoint)"))
    stores = bundle["stores"]
    if not isinstance(stores, dict) \
            or set(stores) != set(cp["stores"]):
        checks.append(_check(
            "bundle:stores", False,
            "bundle stores do not match checkpoint stores"))
        return {"status": "FAIL", "signed": signed, "checks": checks}
    for name in sorted(cp["stores"]):
        commit, entry = cp["stores"][name], stores[name]
        prev_commit = prev["stores"].get(name) if prev else None
        if prev is not None and prev_commit is None:
            checks.append(_check(
                f"store:{name}:continuity", False,
                "store absent from previous checkpoint"))
            continue
        if prev_commit is not None:
            checks.append(_check(
                f"store:{name}:monotonic",
                commit["length"] >= prev_commit["length"],
                f"length {prev_commit['length']} -> "
                f"{commit['length']}"
                if commit["length"] >= prev_commit["length"]
                else "TRUNCATED vs previous checkpoint"))
        if not isinstance(entry, dict) \
                or entry.get("mode") not in ("full", "proofs"):
            checks.append(_check(f"store:{name}", False,
                                 "unknown bundle mode"))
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
            actual = store_commit(records)
            checks.append(_check(
                f"store:{name}:commit", actual == commit,
                "length/head/root match checkpoint" if actual == commit
                else f"commit mismatch: bundle {actual} vs "
                     f"checkpoint {commit}"))
            if prev_commit is not None and prev_commit["length"] > 0:
                prefix = records[:prev_commit["length"]]
                ok = len(prefix) == prev_commit["length"] \
                    and store_commit(prefix) == prev_commit
                checks.append(_check(
                    f"store:{name}:consistency", ok,
                    "previous head/root are an exact prefix"
                    if ok else "prefix rewritten vs previous checkpoint"))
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
            seen, ok_all = set(), True
            for p in proofs:
                if not isinstance(p, dict) or set(p) != {
                        "index", "record_hash", "proof"} \
                        or p["index"] in seen \
                        or not verify_inclusion(
                            p.get("record_hash"), p.get("index"),
                            commit["length"], p.get("proof"),
                            commit["merkle_root"]):
                    ok_all = False
                    break
                seen.add(p["index"])
            checks.append(_check(
                f"store:{name}:proofs", ok_all,
                f"{len(proofs)} inclusion proof(s) verify vs root"
                if ok_all else "an inclusion proof does not verify"))
            if prev_commit is not None and prev_commit["length"] > 0:
                cproof = entry.get("consistency_proof")
                ok = isinstance(cproof, dict) \
                    and cproof.get("index") \
                    == prev_commit["length"] - 1 \
                    and cproof.get("record_hash") \
                    == prev_commit["head_hash"] \
                    and verify_inclusion(
                        cproof["record_hash"], cproof["index"],
                        commit["length"], cproof.get("proof"),
                        commit["merkle_root"])
                checks.append(_check(
                    f"store:{name}:consistency", bool(ok),
                    "previous head retained at original index"
                    if ok else "no valid consistency proof vs "
                               "previous checkpoint"))
    status = "PASS" if all(c["status"] == "pass" for c in checks) \
        else "FAIL"
    return {"status": status, "signed": signed, "checks": checks}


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


def load_bundle(path: str | Path) -> dict:
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError("bundle path must be a real file (symlink refused)")
    data = path.read_bytes()
    if len(data) > MAX_BUNDLE_BYTES:
        raise ValueError("bundle exceeds size cap")
    bundle = strict_json(data)
    if not isinstance(bundle, dict):
        raise ValueError("bundle must be a JSON object")
    return bundle


def load_jsonl_records(path: str | Path) -> list[dict]:
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"store path must be a real file: {path}")
    records = []
    for line in path.read_bytes().splitlines():
        if line.strip():
            records.append(strict_json(line))
    errors = validate_records(records, path.name)
    if errors:
        raise ValueError(f"invalid store {path}: {errors[:3]}")
    return records


# Well-known store files in a workspace dir. Missing files are
# skipped; present-but-invalid files fail closed.
WORKSPACE_STORES = {
    "receipts": "receipts.jsonl",
    "memory": "memory.jsonl",
    "planning": "plans.jsonl",
    "identity": "identities.jsonl",
    "skill_receipts": "skills/receipts.jsonl",
}


def collect_workspace_stores(root: str | Path) -> dict[str, list[dict]]:
    root = Path(root)
    if root.is_symlink() or not root.is_dir():
        raise ValueError("workspace root must be a real directory")
    stores = {}
    for name, rel in WORKSPACE_STORES.items():
        path = root / rel
        if path.exists():
            stores[name] = load_jsonl_records(path)
    cycles_dir = root / "skills" / "cycles"
    if cycles_dir.is_dir() and not cycles_dir.is_symlink():
        records = []
        for artifact_path in sorted(cycles_dir.glob("*.json")):
            if artifact_path.is_symlink():
                raise ValueError("cycle artifact symlink refused")
            artifact = strict_json(artifact_path.read_bytes())
            receipt = artifact.get("receipt") \
                if isinstance(artifact, dict) else None
            if not isinstance(receipt, dict):
                raise ValueError(
                    f"cycle artifact {artifact_path.name} has no receipt")
            records.append(receipt)
        if records:
            records.sort(key=lambda r: r.get("seq", 0))
            errors = validate_records(records, "cycles")
            if errors:
                raise ValueError(f"invalid cycles store: {errors[:3]}")
            stores["cycles"] = records
    if not stores:
        raise ValueError(f"no known stores found under {root}")
    return stores


def checkpoint_workspace(root: str | Path, *, seq: int,
                         prev_checkpoint: dict | None = None,
                         signer_keypair: KeyPair | None = None,
                         signer_id: str | None = None,
                         identity_registry=None,
                         created_at: str | None = None
                         ) -> tuple[dict, dict]:
    """One call: collect every live store in a workspace dir and
    checkpoint them together. Returns (checkpoint, stores)."""
    stores = collect_workspace_stores(root)
    cp = create_checkpoint(
        stores, seq=seq, prev_checkpoint=prev_checkpoint,
        signer_keypair=signer_keypair, signer_id=signer_id,
        identity_registry=identity_registry, created_at=created_at)
    return cp, stores


# ------------------------------------------------------- anchoring (stub)
class AnchorProvider(Protocol):
    """Phase 4 interface. publish() anchors a checkpoint hash
    externally; fetch() returns the anchored hash for a seq, or
    None. The checkpoint hash is the exact value published -- the
    ledger itself never moves on-chain and stays chain-agnostic."""

    def publish(self, checkpoint: dict) -> str: ...
    def fetch(self, seq: int) -> str | None: ...


class LocalFileAnchorProvider:
    """The only provider that exists: a local append-only file of
    {seq, checkpoint_hash}. It is NOT external publication -- it
    proves nothing against the operator -- it exists so the
    interface and call sites are real before phase 4."""

    def __init__(self, path: str | Path):
        self.path = Path(path)

    def publish(self, checkpoint: dict) -> str:
        errors = validate_checkpoint_shape(checkpoint)
        if errors:
            raise ValueError(f"invalid checkpoint: {errors}")
        existing = self.fetch(checkpoint["seq"])
        if existing is not None and existing != checkpoint["hash"]:
            raise ValueError(
                "conflicting anchor for this seq already published")
        if existing is None:
            if self.path.is_symlink():
                raise ValueError("anchor file symlink refused")
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(canonical({
                    "seq": checkpoint["seq"],
                    "checkpoint_hash": checkpoint["hash"]}) + "\n")
        return checkpoint["hash"]

    def fetch(self, seq: int) -> str | None:
        if not self.path.is_file() or self.path.is_symlink():
            return None
        for line in self.path.read_bytes().splitlines():
            if line.strip():
                entry = strict_json(line)
                if entry.get("seq") == seq:
                    return entry.get("checkpoint_hash")
        return None
