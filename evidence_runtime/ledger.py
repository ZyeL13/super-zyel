"""Hash-chained receipt ledger.

Adapted from deadlock/deadlock/audit.py (AuditTrail) and receipt-agent's
hash-chained receipt ledger: each receipt commits to the previous
receipt's hash, so editing or removing history breaks the chain and is
detectable. The ledger is the authoritative record; a verdict that is
not in the ledger did not happen.
"""
from __future__ import annotations

import json

from .schema import GENESIS, Receipt, Verdict, now_iso


class ReceiptLedger:
    def __init__(self) -> None:
        self.receipts: list[Receipt] = []

    def append(self, verdict: Verdict,
               recorded_at: str | None = None) -> Receipt:
        # Never record a verdict the gate could not have produced
        # (e.g. forged ACCEPTED with failed/empty checks).
        errors = verdict.validate()
        if errors:
            raise ValueError(f"refusing to record invalid verdict: {errors}")
        prev = self.receipts[-1].hash if self.receipts else GENESIS
        receipt = Receipt(
            seq=len(self.receipts) + 1, claim_id=verdict.claim_id,
            outcome=verdict.outcome.value,
            verdict_hash=verdict.reproducibility_hash(), prev_hash=prev,
            recorded_at=recorded_at or now_iso())
        receipt.hash = receipt.compute_hash()
        self.receipts.append(receipt)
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
        if anchor is not None:
            expected_length, expected_head = anchor
        if (expected_length is not None
                and len(self.receipts) != expected_length):
            return False
        if expected_head is not None and self.head_hash() != expected_head:
            return False
        prev = GENESIS
        for i, receipt in enumerate(self.receipts, start=1):
            if receipt.seq != i or receipt.prev_hash != prev:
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
    def from_jsonl(cls, text: str) -> "ReceiptLedger":
        ledger = cls()
        for line in text.splitlines():
            if not line.strip():
                continue
            d = json.loads(line)
            ledger.receipts.append(Receipt(
                seq=d["seq"], claim_id=d["claim_id"], outcome=d["outcome"],
                verdict_hash=d["verdict_hash"], prev_hash=d["prev_hash"],
                recorded_at=d["recorded_at"], hash=d["hash"]))
        return ledger
