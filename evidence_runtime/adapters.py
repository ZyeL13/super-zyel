"""Module adapter interfaces.

The TypeScript/Solidity/Aiken codebases stay in their own repos; they
plug into the runtime through these two narrow interfaces (in-process
for Python, JSON/CLI/HTTP across languages). The runtime never imports
a consumer or a chain codebase.

- EvidenceProducer: market-atlas / exit-protocol style. Turns external
  state (market data, chain state, CI results) into hashed EvidenceRefs.
- PolicyEnforcer: agentmeter / sentinel-wallet style. Answers one
  deterministic question about an action: inside policy or not.
"""
from __future__ import annotations

import json
import math
from typing import Protocol, runtime_checkable

from .schema import Action, Check, Claim, EvidenceRef, canonical


@runtime_checkable
class EvidenceProducer(Protocol):
    name: str

    def produce(self, claim: Claim) -> list[EvidenceRef]:
        """Return evidence refs for this claim (possibly empty).

        Empty is a valid, fail-closed answer: the gate will return
        NEEDS_EVIDENCE. Producers must never fabricate evidence.
        """
        ...


@runtime_checkable
class PolicyEnforcer(Protocol):
    name: str

    def check(self, action: Action) -> Check:
        """pass = inside policy, fail = violates policy,
        missing = policy state could not be established."""
        ...


class StaticEvidenceProducer:
    """Thin example: serves pre-captured evidence bytes by kind."""

    def __init__(self, name: str, blobs: dict[str, bytes],
                 source: str = "static"):
        self.name = name
        self._blobs = blobs
        self._source = source

    def produce(self, claim: Claim) -> list[EvidenceRef]:
        refs = []
        for kind in claim.required_evidence:
            if kind in self._blobs:
                refs.append(EvidenceRef.from_bytes(
                    id=f"{self.name}:{kind}", kind=kind, source=self._source,
                    data=self._blobs[kind]))
        return refs

    def data(self) -> dict[str, bytes]:
        return {f"{self.name}:{k}": v for k, v in self._blobs.items()}


class MarketSnapshotProducer:
    """market-atlas/exit-style example: hash a JSON market snapshot.

    In production the snapshot comes from the TS service over HTTP/CLI
    and carries its registry hash; here it is just canonical JSON bytes
    so the integrity path is exercised end to end.
    """

    name = "market-snapshot"

    def __init__(self, snapshot: dict, source: str = "market-atlas"):
        self._snapshot = snapshot
        self._source = source

    def produce(self, claim: Claim) -> list[EvidenceRef]:
        if "market_snapshot" not in claim.required_evidence:
            return []
        data = canonical(self._snapshot).encode()
        return [EvidenceRef.from_bytes(
            id="market-snapshot:1", kind="market_snapshot",
            source=self._source, data=data,
            metadata={"pool": self._snapshot.get("pool")})]

    def data(self) -> dict[str, bytes]:
        return {"market-snapshot:1": canonical(self._snapshot).encode()}


class BudgetPolicyEnforcer:
    """agentmeter/sentinel-style example: spending cap + allowlist.

    Mirrors the on-chain policy (budget, approved providers) as a
    pre-flight deterministic check. The chain validator remains the
    authority; this check can only refuse earlier, never authorise
    what the validator would reject (sentinel-wallet rule).
    """

    name = "budget-policy"

    def __init__(self, max_amount: float,
                 allowed_counterparties: set[str] | None = None):
        if (isinstance(max_amount, bool)
                or not isinstance(max_amount, (int, float))
                or not math.isfinite(max_amount) or max_amount < 0):
            raise ValueError("max_amount must be a finite, "
                             "non-negative number")
        self.max_amount = max_amount
        self.allowed = allowed_counterparties

    def check(self, action: Action) -> Check:
        amount = action.metadata.get("amount")
        counterparty = action.metadata.get("counterparty")
        if amount is None:
            return Check("policy:budget", "missing",
                         "action carries no amount to check")
        if (isinstance(amount, bool)
                or not isinstance(amount, (int, float))
                or not math.isfinite(amount) or amount < 0):
            return Check("policy:budget", "fail",
                         f"amount {amount!r} is not a finite, "
                         f"non-negative number")
        if amount > self.max_amount:
            return Check("policy:budget", "fail",
                         f"amount {amount} exceeds cap {self.max_amount}")
        if self.allowed is not None and counterparty not in self.allowed:
            return Check("policy:budget", "fail",
                         f"counterparty {counterparty!r} not allowlisted")
        return Check("policy:budget", "pass",
                     f"amount {amount} within cap {self.max_amount}")
