"""Evidence-first agent runtime: actions carry evidence, pass a
fail-closed gate, and leave a hash-chained receipt. No LLM verdicts."""
from .adapters import (BudgetPolicyEnforcer, EvidenceProducer,
                       MarketSnapshotProducer, PolicyEnforcer,
                       StaticEvidenceProducer)
from .checkpoint import (AnchorProvider, LocalFileAnchorProvider,
                         build_bundle, checkpoint_workspace,
                         collect_workspace_stores, consistency_proof,
                         create_checkpoint, empty_root, export_bundle,
                         inclusion_proof, load_bundle, load_checkpoint,
                         merkle_root,
                         verify_bundle, verify_consistency,
                         verify_exit_code, verify_inclusion)
from .cycle import (apply_and_record_cycle, build_cycle_artifact,
                    load_cycle_artifact, verify_cycle_artifact,
                    write_cycle_artifact)
from .eval_runner import EvalSuiteError, TrustedEvalRunner
from .gate import evaluate
from .identity import (CTX_APPROVAL, CTX_VERDICT, Identity,
                       IdentityRegistry, KeyPair, ed25519_sign,
                       ed25519_verify, fingerprint,
                       make_skill_approval, make_signed_payload,
                       sign_verdict_identity)
from .ledger import ReceiptLedger
from .cadence import CadencePolicy, CadenceRunner, TickResult
from .calibration import (CalibrationReport, CalibrationStore,
                          Prediction, ResolveResult)
from .memory import AssertResult, MemoryFact, SemanticMemory
from .working_memory import WorkingItem, WorkingMemory
from .planning import (ClaimStepResult, CompletionResult, Plan,
                       PlanState, Planner, Step, StepState,
                       validate_plan)
from .schema import (Action, Check, Claim, Dispute, EvidenceRef, Objection,
                     Outcome, Receipt, Verdict)
from .solana_anchor import (ANCHOR_FORMAT, DEVNET_GENESIS_HASH,
                            DEVNET_RPC, GENESIS_CLUSTERS,
                            LEGACY_ANCHOR_FORMAT, MAINNET_GENESIS_HASH,
                            MEMO_PROGRAM_ID, SolanaAnchorError,
                            SolanaAnchorProvider,
                            SolanaAnchorSearchIncomplete, anchor_memo,
                            anchor_payload, b58decode, b58encode,
                            build_memo_message,
                            build_signed_memo_transaction,
                            parse_anchor_memo)
from .self_improve import (SkillEntry, SkillPatchProposal, SkillRegistry,
                           apply_proposal, evaluate_proposal,
                           make_bound_eval_report, make_eval_evidence)
from .witness_adapter import WitnessGateAdapter, witness_check

__version__ = "0.1.0"
__all__ = ["CTX_APPROVAL", "CTX_VERDICT", "AnchorProvider", "Identity",
           "LocalFileAnchorProvider", "build_bundle",
           "checkpoint_workspace", "collect_workspace_stores",
           "create_checkpoint", "export_bundle", "inclusion_proof",
           "load_bundle", "load_checkpoint", "merkle_root",
           "verify_bundle",
           "verify_inclusion", "consistency_proof",
           "verify_consistency", "verify_exit_code", "empty_root",
           "IdentityRegistry", "KeyPair", "Action", "AssertResult", "BudgetPolicyEnforcer", "Check", "Claim", "Dispute", "EvalSuiteError", "ClaimStepResult", "CompletionResult", "CadencePolicy", "CadenceRunner", "TickResult", "CalibrationReport", "CalibrationStore", "MemoryFact",
           "Plan", "Prediction", "ResolveResult", "WorkingItem",
           "WorkingMemory",
           "PlanState", "Planner", "SemanticMemory", "Step",
           "StepState",
           "EvidenceProducer", "EvidenceRef", "MarketSnapshotProducer",
           "Objection", "Outcome", "PolicyEnforcer", "Receipt",
           "ReceiptLedger", "SkillEntry", "SkillPatchProposal",
           "SkillRegistry", "StaticEvidenceProducer", "TrustedEvalRunner", "Verdict",
           "WitnessGateAdapter", "apply_and_record_cycle", "apply_proposal",
           "build_cycle_artifact", "evaluate", "load_cycle_artifact",
           "verify_cycle_artifact", "write_cycle_artifact",
           "evaluate_proposal", "make_bound_eval_report", "validate_plan",
           "make_eval_evidence", "witness_check", "ed25519_sign",
           "ANCHOR_FORMAT", "DEVNET_GENESIS_HASH", "DEVNET_RPC",
           "GENESIS_CLUSTERS", "LEGACY_ANCHOR_FORMAT",
           "MAINNET_GENESIS_HASH", "MEMO_PROGRAM_ID",
           "SolanaAnchorError", "SolanaAnchorProvider",
           "SolanaAnchorSearchIncomplete",
           "anchor_memo", "anchor_payload", "b58decode",
           "b58encode", "build_memo_message",
           "build_signed_memo_transaction", "parse_anchor_memo",
           "ed25519_verify", "fingerprint", "make_skill_approval",
           "make_signed_payload", "sign_verdict_identity"]
