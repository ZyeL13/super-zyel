"""Hash-chained receipt ledger.

Adapted from deadlock/deadlock/audit.py (AuditTrail) and receipt-agent's
hash-chained receipt ledger: each receipt commits to the previous
receipt's hash, so editing or removing history breaks the chain and is
detectable.

Only verdicts provably produced by the gate are recorded: the gate
signs every verdict with a runtime-held HMAC key, and append()
verifies that signature. A verdict object invented elsewhere, or a
real verdict with its outcome/checks flipped afterwards, has no valid
signature and is refused. Trust boundary, plainly: code in this
process that can call gate.evaluate() can obtain signed verdicts
legitimately and is inside the boundary; the signature stops verdict
objects arriving from outside that path (deserialized, forged, or
mutated), it does not stop the gate's own callers.

Phase 2 (identity.py) adds the asymmetric path: a verdict carrying
an identity signature from a registered agent key (GRANTED scope
``verdict_sign`` -- registration alone grants nothing; nonce
consumed in the identity log via an authenticated nonce_use event
signed by the verdict signer's key, so append() needs
``signer_keypair``) is accepted when the ledger is given the
identity registry, even without the per-process HMAC. An identity
signature that is present but invalid is refused outright, never
fallen back from.

When an identity registry is supplied, identity signatures are
required BY DEFAULT (require_identity_signature=None resolves to
True); explicitly passing False re-enables the legacy HMAC path,
and every receipt records its provenance -- ``"identity"`` vs
``"legacy-hmac"`` -- via receipt_provenance()/provenance, so a
legacy acceptance is never reported as identity-grade. Pin the
registry with expected_registry_anchor /
expected_genesis_fingerprint; mismatch fails closed at
construction and at every append.
"""
from __future__ import annotations

import json
import re

from .gate import strict_json, verdict_signature_valid
from .schema import GENESIS, Outcome, Receipt, Verdict, now_iso

_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_RECEIPT_KEYS = {"seq", "claim_id", "outcome", "verdict_hash",
                 "prev_hash", "recorded_at", "hash"}


class ReceiptLedger:
    def __init__(self, identity_registry=None,
                 require_identity_signature: bool | None = None,
                 *, expected_registry_anchor=None,
                 expected_genesis_fingerprint: str | None = None
                 ) -> None:
        if require_identity_signature is not None and \
                type(require_identity_signature) is not bool:
            raise ValueError(
                "require_identity_signature must be a bool or None")
        if identity_registry is None and (
                expected_registry_anchor is not None
                or expected_genesis_fingerprint is not None):
            raise ValueError(
                "registry pins supplied without an identity registry")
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
        self._provenance: list[str] = []
        self._check_registry_pins()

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
        """Per-receipt acceptance path, in seq order: "identity",
        "legacy-hmac", or "unverified-loaded" (from_jsonl)."""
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
        an authenticated nonce_use event signed by that key."""
        self._check_registry_pins()
        # Never record a verdict the gate did not produce. Shape
        # validation alone is not provenance: an invented ACCEPTED
        # verdict with plausible checks passes validate(), so the
        # gate's HMAC signature is required as well.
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
            from .identity import (CTX_VERDICT,
                                   verdict_identity_fields)
            self.identity_registry.verify_signed_payload(
                identity_sig, expected_context=CTX_VERDICT,
                expected_fields=verdict_identity_fields(verdict),
                scope="verdict_sign", consume_nonce=True,
                nonce_signer_keypair=signer_keypair)
            provenance = "identity"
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
        ledger = cls(**kwargs)
        for line in text.splitlines():
            if not line.strip():
                continue
            try:
                d = strict_json(line.encode("utf-8"))
            except (ValueError, UnicodeDecodeError) as exc:
                raise ValueError(f"malformed ledger line: {exc}") from exc
            if not isinstance(d, dict) or set(d) != _RECEIPT_KEYS:
                raise ValueError(
                    f"ledger receipt must have exactly {sorted(_RECEIPT_KEYS)}")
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
            ledger.receipts.append(Receipt(
                seq=d["seq"], claim_id=d["claim_id"], outcome=d["outcome"],
                verdict_hash=d["verdict_hash"], prev_hash=d["prev_hash"],
                recorded_at=d["recorded_at"], hash=d["hash"]))
            # Loaded receipts carry no acceptance evidence.
            ledger._provenance.append("unverified-loaded")
        return ledger
