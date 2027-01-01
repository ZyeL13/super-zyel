"""Hash-chained receipt ledger.

Adapted from deadlock/deadlock/audit.py (AuditTrail) and receipt-agent's
hash-chained receipt ledger: each receipt commits to the previous
receipt's hash, so editing or removing history breaks the chain and is
detectable.

Provenance is explicit per receipt (receipt_provenance()/provenance),
because "recorded" is not one strength:

- ``"identity-anchored"`` / ``"identity-unanchored"``: the verdict
  carries BOTH a valid gate HMAC (the gate produced it in this
  process) AND a valid identity signature from a registered key
  with GRANTED ``verdict_sign`` scope, verified against a registry
  the operator pinned (anchored) or did not pin (unanchored -- the
  registry file's genesis is then exactly as asserted as the
  signatures it vouches for, so it is labelled, never plain
  "identity"). ``require_anchored_identity=True`` refuses the
  unanchored case outright.
- ``"signer-minted-anchored"`` / ``"signer-minted-unanchored"``:
  identity signature only, no gate HMAC. A granted signer can sign
  a hand-made ACCEPTED verdict the gate never evaluated, so this
  is REFUSED by default; only a ledger constructed with
  ``allow_signer_minted=True`` records it, under this label, never
  as gate-produced.
- ``"legacy-hmac"``: gate HMAC only, no identity signature. The
  gate signs every verdict with a runtime-held HMAC key, so an
  invented or outcome-flipped verdict object is refused; but the
  signing function is callable by any gate importer in-process.
  Trust boundary, plainly: code in this process that can call
  gate.evaluate() can obtain signed verdicts legitimately and is
  inside the boundary; the signature stops verdict objects
  arriving from outside that path (deserialized, forged, mutated),
  it does not stop the gate's own callers.
- ``"unverified-loaded"``: loaded from JSONL; shape only.

An identity signature that is present but invalid is refused
outright, never fallen back from. When an identity registry is
supplied, identity signatures are required BY DEFAULT
(require_identity_signature=None resolves to True); explicitly
passing False re-enables legacy HMAC-only acceptance, labelled.
Pin the registry with expected_registry_anchor /
expected_genesis_fingerprint (or pin it at IdentityRegistry
construction); mismatch fails closed at construction and at every
append, and pinning is what earns the "-anchored" label.

Persistence: ``path=None`` (default) keeps receipts in memory
only, exactly as before. With ``path=...`` the ledger is a
whole-file JSONL store like every other store here: appends hold
the cross-process store lock across refresh + derive + atomic
save, so concurrent writers serialise and extend the true
on-disk head instead of clobbering each other from stale
snapshots (audit ff5dd38 C2 class). Loaded/adopted receipts carry
"unverified-loaded" provenance; only receipts this instance
accepted live keep their acceptance label.
"""
from __future__ import annotations

import json
import re
import threading
from pathlib import Path

from ._store_lock import atomic_write as _atomic_write
from ._store_lock import store_lock
from .gate import strict_json, verdict_signature_valid
from .schema import GENESIS, Outcome, Receipt, Verdict, now_iso

_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_RECEIPTS = 100_000
MAX_ENTRY_BYTES = 65_536
MAX_STORE_BYTES = 64 * 1024 * 1024
_RECEIPT_KEYS = {"seq", "claim_id", "outcome", "verdict_hash",
                 "prev_hash", "recorded_at", "hash"}


class ReceiptLedger:
    def __init__(self, identity_registry=None,
                 require_identity_signature: bool | None = None,
                 *, path: str | Path | None = None,
                 expected_registry_anchor=None,
                 expected_genesis_fingerprint: str | None = None,
                 allow_signer_minted: bool = False,
                 require_anchored_identity: bool = False
                 ) -> None:
        if require_identity_signature is not None and \
                type(require_identity_signature) is not bool:
            raise ValueError(
                "require_identity_signature must be a bool or None")
        for name, flag in (
                ("allow_signer_minted", allow_signer_minted),
                ("require_anchored_identity",
                 require_anchored_identity)):
            if type(flag) is not bool:
                raise ValueError(f"{name} must be a bool")
        if identity_registry is None and (
                expected_registry_anchor is not None
                or expected_genesis_fingerprint is not None
                or allow_signer_minted
                or require_anchored_identity):
            raise ValueError(
                "identity options supplied without an identity "
                "registry")
        self.receipts: list[Receipt] = []
        self.identity_registry = identity_registry
        # A supplied registry means identity-grade by default;
        # legacy HMAC acceptance must be opted into explicitly.
        self.require_identity_signature = (
            identity_registry is not None
            if require_identity_signature is None
            else require_identity_signature)
        self.expected_registry_anchor = expected_registry_anchor
        self.expected_genesis_fingerprint = \
            expected_genesis_fingerprint
        # Identity signature without gate production: refused
        # unless explicitly allowed, and then labelled
        # signer-minted (audit eca06e3 N2).
        self.allow_signer_minted = allow_signer_minted
        # Unpinned registry: labelled identity-unanchored by
        # default, refused outright when this is set (N1).
        self.require_anchored_identity = require_anchored_identity
        self._provenance: list[str] = []
        self._lock = threading.RLock()
        self.path: Path | None = None
        if path is not None:
            if not isinstance(path, (str, Path)):
                raise ValueError("ledger store path must be str/Path")
            self.path = Path(path)
            self._guard_path()
            if self.path.exists():
                self.receipts = self._disk_receipts() or []
                self._provenance = \
                    ["unverified-loaded"] * len(self.receipts)
        self._check_registry_pins()

    # -- persistence (path-backed ledgers only) ----------------------
    def _guard_path(self) -> None:
        assert self.path is not None
        if self.path.is_symlink():
            raise ValueError(
                f"refusing symlinked ledger store: {self.path}")
        if self.path.parent.is_symlink():
            raise ValueError(
                "refusing ledger store under symlinked dir: "
                f"{self.path.parent}")
        if self.path.exists() and not self.path.is_file():
            raise ValueError(
                f"ledger store is not a regular file: {self.path}")

    def _disk_receipts(self) -> list[Receipt] | None:
        """Receipts currently on disk, or None when no file.
        Malformed content raises: a whole-file rewrite must never
        silently clobber state it cannot read."""
        if self.path is None or not self.path.exists():
            return None
        self._guard_path()
        raw = self.path.read_bytes()
        if len(raw) > MAX_STORE_BYTES:
            raise ValueError("ledger store exceeds size cap")
        receipts: list[Receipt] = []
        for line in raw.splitlines():
            if not line.strip():
                continue
            if len(line) > MAX_ENTRY_BYTES:
                raise ValueError("ledger receipt exceeds entry cap")
            receipts.append(self._parse_receipt_line(line))
            if len(receipts) > MAX_RECEIPTS:
                raise ValueError("ledger store exceeds receipt cap")
        return receipts

    def _refresh_from_disk(self) -> None:
        """Adopt receipts another writer landed before deriving
        the next seq/prev_hash. Disk extending memory reloads;
        memory extending disk (a prior save never landed)
        proceeds; diverged histories refuse. Call under the
        store lock."""
        if self.path is None:
            return
        disk = self._disk_receipts()
        if disk is None:
            return
        ours = [r.hash for r in self.receipts]
        theirs = [r.hash for r in disk]
        if theirs == ours:
            return
        if len(theirs) > len(ours) and theirs[:len(ours)] == ours:
            kept = self._provenance[:len(disk)]
            self.receipts = disk
            self._provenance = kept + ["unverified-loaded"] * (
                len(disk) - len(kept))
            return
        if len(ours) > len(theirs) and ours[:len(theirs)] == theirs:
            return
        raise ValueError(
            "ledger store on disk has diverged from this "
            "instance's receipts; refusing to overwrite a "
            "concurrent writer's receipts -- reload and retry")

    def _save(self) -> None:
        if self.path is None:
            return
        self._guard_path()
        # CAS guard under the store lock: a writer bypassing the
        # lock still cannot be silently clobbered.
        disk = self._disk_receipts()
        if disk is not None:
            theirs = [r.hash for r in disk]
            ours = [r.hash for r in self.receipts]
            if theirs != ours and not (
                    len(theirs) < len(ours)
                    and ours[:len(theirs)] == theirs):
                raise ValueError(
                    "ledger store changed on disk under this "
                    "instance; refusing to clobber concurrent "
                    "receipts -- retry so the store refreshes")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.parent.is_symlink():
            raise ValueError("refusing ledger store under symlinked dir")
        data = "".join(
            json.dumps(r.to_dict(), sort_keys=True) + "\n"
            for r in self.receipts).encode("utf-8")
        if len(data) > MAX_STORE_BYTES:
            raise ValueError("ledger store exceeds size cap")
        _atomic_write(self.path, data)

    def identity_anchored(self) -> bool:
        """Whether identity results from this ledger are anchored
        by an operator pin (registry-construction or ledger pin)."""
        if self.identity_registry is None:
            return False
        return self.identity_registry.anchored(
            expected_anchor=self.expected_registry_anchor,
            expected_genesis_fingerprint=
            self.expected_genesis_fingerprint)

    def _check_registry_pins(self) -> None:
        if self.identity_registry is not None:
            self.identity_registry.check_expected()
            if self.expected_registry_anchor is not None or \
                    self.expected_genesis_fingerprint is not None:
                self.identity_registry.check_expected(
                    expected_anchor=self.expected_registry_anchor,
                    expected_genesis_fingerprint=
                    self.expected_genesis_fingerprint)

    @property
    def provenance(self) -> list[str]:
        """Per-receipt acceptance path, in seq order:
        "identity-anchored" / "identity-unanchored" (gate-produced
        + identity-signed), "signer-minted-anchored" /
        "signer-minted-unanchored" (identity-signed only, explicit
        opt-in), "legacy-hmac", or "unverified-loaded"
        (from_jsonl). There is no plain "identity": anchoring is
        always stated."""
        return list(self._provenance)

    def receipt_provenance(self, seq: int) -> str:
        if type(seq) is not int or not 1 <= seq <= len(self._provenance):
            raise ValueError(f"unknown receipt seq: {seq!r}")
        return self._provenance[seq - 1]

    def append(self, verdict: Verdict,
               recorded_at: str | None = None,
               *, signer_keypair=None) -> Receipt:
        """signer_keypair is the verdict signer's keypair, required
        for identity-signed verdicts: consuming the nonce records
        an authenticated nonce_use event signed by that key.

        Path-backed ledgers append under the cross-process store
        lock with a disk refresh first, so seq/prev_hash extend
        the true on-disk head and concurrent writers serialise
        instead of clobbering. A failed append restores the
        pre-append in-memory state; if identity nonce consumption
        already landed in the registry and the ledger save then
        fails, the nonce stays burned and the failure is loud --
        the receipt is never half-recorded."""
        with self._lock, store_lock(self.path, label="ledger"):
            self._refresh_from_disk()
            if self.path is not None and \
                    len(self.receipts) >= MAX_RECEIPTS:
                raise ValueError("ledger receipt cap reached")
            receipts_before = list(self.receipts)
            provenance_before = list(self._provenance)
            try:
                return self._append_locked(
                    verdict, recorded_at,
                    signer_keypair=signer_keypair)
            except BaseException:
                self.receipts = receipts_before
                self._provenance = provenance_before
                raise

    def _append_locked(self, verdict: Verdict,
                       recorded_at: str | None = None,
                       *, signer_keypair=None) -> Receipt:
        self._check_registry_pins()
        # Shape validation alone is not provenance: an invented
        # ACCEPTED verdict with plausible checks passes validate().
        # Gate production is proven by the gate HMAC; identity
        # attestation is proven by the identity signature. The two
        # are never conflated (audit eca06e3 N2): identity-only is
        # signer-minted, refused unless explicitly allowed.
        if not isinstance(verdict, Verdict):
            raise ValueError("refusing to record a non-Verdict object")
        errors = verdict.validate()
        if errors:
            raise ValueError(f"refusing to record invalid verdict: {errors}")
        identity_sig = getattr(verdict, "identity_signature", None)
        if identity_sig is not None:
            # Present but unverifiable is refused outright: silently
            # falling back to the HMAC would let a forged identity
            # claim ride along unexamined.
            if self.identity_registry is None:
                raise ValueError(
                    "verdict carries an identity signature but this "
                    "ledger has no identity registry to verify it")
            anchored = self.identity_anchored()
            if self.require_anchored_identity and not anchored:
                raise ValueError(
                    "this ledger requires an anchored identity "
                    "registry (pin the genesis fingerprint or a "
                    "registry anchor); refusing identity-unanchored "
                    "verdict")
            from .identity import (CTX_VERDICT,
                                   verdict_identity_fields)
            # Verify first WITHOUT consuming the nonce: a refusal
            # below (signer-minted not allowed) must not burn it.
            self.identity_registry.verify_signed_payload(
                identity_sig, expected_context=CTX_VERDICT,
                expected_fields=verdict_identity_fields(verdict),
                scope="verdict_sign")
            gate_produced = verdict_signature_valid(verdict)
            if gate_produced:
                provenance = ("identity-anchored" if anchored
                              else "identity-unanchored")
            elif self.allow_signer_minted:
                provenance = ("signer-minted-anchored" if anchored
                              else "signer-minted-unanchored")
            else:
                raise ValueError(
                    "refusing signer-minted verdict: identity "
                    "signature present but no valid gate signature, "
                    "so the gate did not produce this verdict. "
                    "Construct the ledger with "
                    "allow_signer_minted=True to record it under "
                    "that label")
            self.identity_registry.verify_signed_payload(
                identity_sig, expected_context=CTX_VERDICT,
                expected_fields=verdict_identity_fields(verdict),
                scope="verdict_sign", consume_nonce=True,
                nonce_signer_keypair=signer_keypair)
        elif self.require_identity_signature:
            raise ValueError(
                "this ledger requires an identity-signed verdict; "
                "the per-process HMAC path is disabled here")
        elif not verdict_signature_valid(verdict):
            raise ValueError(
                "refusing to record a verdict without a valid gate "
                "signature: only verdicts produced by gate.evaluate() "
                "in this process can be recorded")
        else:
            provenance = "legacy-hmac"
        prev = self.receipts[-1].hash if self.receipts else GENESIS
        receipt = Receipt(
            seq=len(self.receipts) + 1, claim_id=verdict.claim_id,
            outcome=verdict.outcome.value,
            verdict_hash=verdict.reproducibility_hash(), prev_hash=prev,
            recorded_at=recorded_at or now_iso())
        receipt.hash = receipt.compute_hash()
        self.receipts.append(receipt)
        self._provenance.append(provenance)
        # Persist last: a save failure propagates and append()
        # rolls the in-memory receipt back, so memory and disk
        # never disagree about whether this receipt landed.
        self._save()
        return receipt

    def anchor(self) -> tuple[int, str]:
        """(length, head hash) to store OUTSIDE the ledger.

        Without an external anchor, truncation to a valid prefix (or a
        full rewrite) is undetectable from the ledger alone; the chain
        only proves internal consistency. With an anchor recorded
        elsewhere, verify_chain(anchor=...) detects both.
        """
        return (len(self.receipts), self.head_hash())

    def verify_chain(self, *, expected_head: str | None = None,
                     expected_length: int | None = None,
                     anchor: tuple[int, str] | None = None) -> bool:
        # Strict anchor types: bool/float/str lookalikes fail closed
        # instead of comparing equal by accident (True == 1).
        if anchor is not None:
            if not isinstance(anchor, (tuple, list)) or len(anchor) != 2:
                return False
            expected_length, expected_head = anchor
        if expected_length is not None and (
                type(expected_length) is not int or expected_length < 0):
            return False
        if expected_head is not None and (
                not isinstance(expected_head, str)
                or not _HASH_RE.match(expected_head)):
            return False
        if (expected_length is not None
                and len(self.receipts) != expected_length):
            return False
        if expected_head is not None and self.head_hash() != expected_head:
            return False
        prev = GENESIS
        for i, receipt in enumerate(self.receipts, start=1):
            if type(receipt.seq) is not int or receipt.seq != i \
                    or receipt.prev_hash != prev:
                return False
            if receipt.outcome not in {o.value for o in Outcome}:
                return False
            if receipt.compute_hash() != receipt.hash:
                return False
            prev = receipt.hash
        return True

    def head_hash(self) -> str:
        return self.receipts[-1].hash if self.receipts else GENESIS

    def to_jsonl(self) -> str:
        return "\n".join(json.dumps(r.to_dict(), sort_keys=True)
                         for r in self.receipts)

    @staticmethod
    def _parse_receipt_line(line: bytes) -> Receipt:
        try:
            d = strict_json(line)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError(f"malformed ledger line: {exc}") from exc
        if not isinstance(d, dict) or set(d) != _RECEIPT_KEYS:
            raise ValueError(
                f"ledger receipt must have exactly "
                f"{sorted(_RECEIPT_KEYS)}")
        if type(d["seq"]) is not int or d["seq"] < 1:
            raise ValueError("ledger seq must be a positive int")
        if not isinstance(d["claim_id"], str) or not d["claim_id"]:
            raise ValueError("ledger claim_id must be a non-empty str")
        if d["outcome"] not in {o.value for o in Outcome}:
            raise ValueError(f"unknown ledger outcome: {d['outcome']!r}")
        for key in ("verdict_hash", "prev_hash", "hash"):
            if not isinstance(d[key], str) or not _HASH_RE.match(d[key]):
                raise ValueError(f"ledger {key} must be a sha256 hex")
        if not isinstance(d["recorded_at"], str) or not d["recorded_at"]:
            raise ValueError("ledger recorded_at must be a string")
        return Receipt(
            seq=d["seq"], claim_id=d["claim_id"],
            outcome=d["outcome"], verdict_hash=d["verdict_hash"],
            prev_hash=d["prev_hash"], recorded_at=d["recorded_at"],
            hash=d["hash"])

    @classmethod
    def from_jsonl(cls, text: str, **kwargs) -> "ReceiptLedger":
        """Load receipts with strict shape validation.

        Duplicate JSON keys, non-integer seq, unknown outcomes, and
        malformed hashes are rejected with ValueError, never loaded
        into a chain that then 'verifies'. Note: loading proves shape
        only; authenticity still needs verify_chain(anchor=...) with
        an externally stored anchor."""
        if not isinstance(text, str):
            raise ValueError("ledger JSONL must be a string")
        if kwargs.get("path") is not None:
            raise ValueError(
                "from_jsonl loads text into an in-memory ledger; "
                "use ReceiptLedger(path=...) for a file-backed "
                "store (combining both would double-load)")
        ledger = cls(**kwargs)
        for line in text.splitlines():
            if not line.strip():
                continue
            ledger.receipts.append(
                cls._parse_receipt_line(line.encode("utf-8")))
            # Loaded receipts carry no acceptance evidence.
            ledger._provenance.append("unverified-loaded")
        return ledger
