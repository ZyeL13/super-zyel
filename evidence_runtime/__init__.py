"""Evidence-first agent runtime: actions carry evidence, pass a
fail-closed gate, and leave a hash-chained receipt. No LLM verdicts."""
from .adapters import (BudgetPolicyEnforcer, EvidenceProducer,
                       MarketSnapshotProducer, PolicyEnforcer,
                       StaticEvidenceProducer)
from .gate import evaluate
from .ledger import ReceiptLedger
from .schema import (Action, Check, Claim, Dispute, EvidenceRef, Objection,
                     Outcome, Receipt, Verdict)
from .witness_adapter import WitnessGateAdapter, witness_check

__version__ = "0.1.0"
__all__ = ["Action", "BudgetPolicyEnforcer", "Check", "Claim", "Dispute",
           "EvidenceProducer", "EvidenceRef", "MarketSnapshotProducer",
           "Objection", "Outcome", "PolicyEnforcer", "Receipt",
           "ReceiptLedger", "StaticEvidenceProducer", "Verdict",
           "WitnessGateAdapter", "evaluate", "witness_check"]
