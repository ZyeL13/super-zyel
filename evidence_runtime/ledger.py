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
        self._check_registry_pins()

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
        an authenticated nonce_use event signed by that key."""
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
