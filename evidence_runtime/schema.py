"""Unified schema for the evidence-first agent runtime.

Provenance (adapted, not copied wholesale):
- Verdict outcomes and the "ACCEPTED is impossible with failed checks" rule:
  deadlock/deadlock/verdict.py + receipt-agent/receipt_agent.py. Both used
  the spelling "NEEDS EVIDENCE"; the canonical value here is NEEDS_EVIDENCE.
- EvidenceRef integrity fields (sha256/size/source/captured_at):
  deadlock/deadlock/evidence.py (EvidenceRecord).
- Check(name, status pass|fail|missing, detail): receipt-agent.
- Objection/Dispute (evidence-referenced objections, round cap):
  deadlock/deadlock/dispute.py.
- Canonical JSON + sha256 helpers: receipt-agent + witness verdict digest.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum

GENESIS = "0" * 64
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Outcome(str, Enum):
    ACCEPTED = "ACCEPTED"
    REJECTED = "REJECTED"
    NEEDS_EVIDENCE = "NEEDS_EVIDENCE"


@dataclass
class Check:
    """One deterministic check. status: pass | fail | missing."""
    name: str
    status: str
    detail: str = ""

    def __post_init__(self):
        if not isinstance(self.name, str) or not self.name:
            raise ValueError("check name must be a non-empty string")
        if not isinstance(self.detail, str):
            raise ValueError("check detail must be a string")
        if self.status not in ("pass", "fail", "missing"):
            raise ValueError(f"invalid check status: {self.status!r}")

    def to_dict(self) -> dict:
        return {"name": self.name, "status": self.status,
                "detail": self.detail}


@dataclass
class EvidenceRef:
    """A reference to evidence plus its integrity commitment.

    The bytes themselves live with the producer (GitHub, a market-data
    store, a TEE, ...); the runtime only carries the hash so altered
    evidence is detected, never silently trusted (deadlock vault rule).
    """
    id: str
    kind: str            # e.g. "commit", "test_report", "market_snapshot"
    source: str          # producer identifier / URI
    sha256: str
    size_bytes: int = 0
    captured_at: str = field(default_factory=now_iso)
    metadata: dict = field(default_factory=dict)

    @classmethod
    def from_bytes(cls, *, id: str, kind: str, source: str, data: bytes,
                   captured_at: str | None = None,
                   metadata: dict | None = None) -> "EvidenceRef":
        return cls(id=id, kind=kind, source=source,
                   sha256=sha256_hex(data), size_bytes=len(data),
                   captured_at=captured_at or now_iso(),
                   metadata=metadata or {})

    @property
    def hash_well_formed(self) -> bool:
        return isinstance(self.sha256, str) and bool(
            _SHA256_RE.match(self.sha256))

    def verify(self, data: bytes) -> bool:
        return (isinstance(data, (bytes, bytearray)) and bool(data)
                and self.hash_well_formed
                and type(self.size_bytes) is int
                and sha256_hex(bytes(data)) == self.sha256
                and len(data) == self.size_bytes)

    def to_dict(self) -> dict:
        return {"id": self.id, "kind": self.kind, "source": self.source,
                "sha256": self.sha256, "size_bytes": self.size_bytes,
                "captured_at": self.captured_at, "metadata": self.metadata}


@dataclass
class Action:
    """Something an agent did or wants to do."""
    id: str
    actor: str
    kind: str            # e.g. "code_change", "payment", "post"
    description: str = ""
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"id": self.id, "actor": self.actor, "kind": self.kind,
                "description": self.description, "metadata": self.metadata}


@dataclass
class Claim:
    """An agent's assertion about an action. A claim is never a fact."""
    id: str
    action: Action
    claim_type: str      # e.g. "tests_pass", "bug_fixed", "shipped"
    statement: str
    required_evidence: tuple[str, ...] = ()
    evidence: list[EvidenceRef] = field(default_factory=list)
    created_at: str = field(default_factory=now_iso)

    def evidence_kinds(self) -> set[str]:
        return {e.kind for e in self.evidence}

    def to_dict(self) -> dict:
        return {"id": self.id, "action": self.action.to_dict(),
                "claim_type": self.claim_type, "statement": self.statement,
                "required_evidence": list(self.required_evidence),
                "evidence": [e.to_dict() for e in self.evidence],
                "created_at": self.created_at}

    def claim_hash(self) -> str:
        body = self.to_dict()
        body.pop("created_at")
        return sha256_hex(canonical(body))


@dataclass
class Verdict:
    outcome: Outcome
    claim_id: str
    claim_hash: str
    checks: list[Check] = field(default_factory=list)
    evidence_refs: list[str] = field(default_factory=list)
    rationale: str = ""
    decided_at: str = field(default_factory=now_iso)
    # HMAC by the gate over reproducibility_hash(); empty on any
    # verdict the gate did not produce. Excluded from to_dict /
    # reproducibility_hash (it signs that hash).
    signature: str = ""
    # Asymmetric identity signature (identity.py sign_verdict_identity):
    # a signed-payload dict verifiable by third parties against the
    # identity registry, no shared secret. Excluded from to_dict /
    # reproducibility_hash like the HMAC above.
    identity_signature: dict | None = None

    def validate(self) -> list[str]:
        errors = []
        if not isinstance(self.outcome, Outcome):
            errors.append("outcome must be an Outcome")
        if not isinstance(self.claim_id, str) or not self.claim_id:
            errors.append("claim_id must be a non-empty string")
        if not isinstance(self.claim_hash, str) or not _SHA256_RE.match(
                self.claim_hash):
            errors.append("claim_hash must be a sha256 hex digest")
        if not isinstance(self.checks, list):
            errors.append("checks must be a list")
            return errors
        if not isinstance(self.evidence_refs, list) or not all(
                isinstance(r, str) for r in self.evidence_refs):
            errors.append("evidence_refs must be a list of strings")
        if not isinstance(self.signature, str):
            errors.append("signature must be a string")
        if self.identity_signature is not None and \
                not isinstance(self.identity_signature, dict):
            errors.append("identity_signature must be a dict or None")
        if not isinstance(self.rationale, str) or not self.rationale.strip():
            errors.append("rationale must not be empty")
        if not all(isinstance(c, Check) for c in self.checks):
            errors.append("checks must be Check objects")
            return errors
        bad = [c for c in self.checks if c.status != "pass"]
        if bad and self.outcome is Outcome.ACCEPTED:
            errors.append(
                "ACCEPTED is impossible with failed/missing checks")
        if self.outcome is Outcome.ACCEPTED and not self.checks:
            errors.append("ACCEPTED requires at least one passing check")
        if self.outcome is Outcome.REJECTED and not any(
                c.status == "fail" for c in self.checks):
            errors.append("REJECTED requires at least one failed check")
        if self.outcome is Outcome.NEEDS_EVIDENCE and (
                not any(c.status == "missing" for c in self.checks)
                or any(c.status == "fail" for c in self.checks)):
            errors.append(
                "NEEDS_EVIDENCE requires a missing check and no failures")
        return errors

    def to_dict(self) -> dict:
        return {"outcome": self.outcome.value, "claim_id": self.claim_id,
                "claim_hash": self.claim_hash,
                "checks": [c.to_dict() for c in self.checks],
                "evidence_refs": list(self.evidence_refs),
                "rationale": self.rationale, "decided_at": self.decided_at}

    def reproducibility_hash(self) -> str:
        """Same case, same hash (timestamps excluded; deadlock rule)."""
        body = self.to_dict()
        body.pop("decided_at")
        return sha256_hex(canonical(body))


@dataclass
class Receipt:
    """One hash-chained ledger record committing to a verdict."""
    seq: int
    claim_id: str
    outcome: str
    verdict_hash: str
    prev_hash: str
    recorded_at: str = field(default_factory=now_iso)
    hash: str = ""

    def body(self) -> dict:
        return {"seq": self.seq, "claim_id": self.claim_id,
                "outcome": self.outcome, "verdict_hash": self.verdict_hash,
                "prev_hash": self.prev_hash, "recorded_at": self.recorded_at}

    def compute_hash(self) -> str:
        return sha256_hex(canonical(self.body()))

    def to_dict(self) -> dict:
        return {**self.body(), "hash": self.hash}


MAX_DISPUTE_ROUNDS = 3


@dataclass
class Objection:
    id: str
    by: str
    statement: str
    evidence_refs: list[str]
    round: int

    def to_dict(self) -> dict:
        return {"id": self.id, "by": self.by, "statement": self.statement,
                "evidence_refs": self.evidence_refs, "round": self.round}


@dataclass
class Dispute:
    """Bounded dispute over a claim (deadlock protocol, adapted).

    Every objection must reference specific, known evidence; unreferenced
    objections are rejected by the protocol, not debated. Rounds are
    capped so a dispute cannot loop forever.
    """
    claim_id: str
    objections: list[Objection] = field(default_factory=list)
    current_round: int = 1

    def raise_objection(self, by: str, statement: str,
                        evidence_refs: list[str],
                        known_evidence_ids: set[str]) -> Objection:
        if not isinstance(evidence_refs, (list, tuple)) or not all(
                isinstance(r, str) for r in evidence_refs):
            raise ValueError("evidence_refs must be a list of strings")
        if not evidence_refs:
            raise ValueError(
                "objection must reference evidence; "
                "unreferenced objections are not admitted")
        unknown = [r for r in evidence_refs if r not in known_evidence_ids]
        if unknown:
            raise ValueError(f"objection references unknown evidence: {unknown}")
        if self.current_round > MAX_DISPUTE_ROUNDS:
            raise ValueError(
                f"dispute round cap ({MAX_DISPUTE_ROUNDS}) reached")
        obj = Objection(id=f"OBJ-{len(self.objections) + 1:03d}", by=by,
                        statement=statement,
                        evidence_refs=list(evidence_refs),
                        round=self.current_round)
        self.objections.append(obj)
        return obj

    def advance_round(self) -> None:
        self.current_round += 1
