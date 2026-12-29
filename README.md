# super-zyel — no receipt, no claim

Zyel's super agent, built evidence-first. Its core is
**evidence-runtime**: every agent action carries evidence,
passes a deterministic **fail-closed gate**, and leaves a
**hash-chained receipt**. Exactly three verdicts — `ACCEPTED`,
`REJECTED`, `NEEDS_EVIDENCE` — and no LLM anywhere in the verdict path
(an arbiter may explain a verdict afterwards; it cannot override a
deterministic check).

```bash
python3 -m evidence_runtime          # end-to-end demo
python3 -m pytest                    # test suite
```

Stdlib only, Python ≥ 3.11.

## Architecture

```
agent ──Claim(Action + required evidence kinds)──► gate.evaluate()
EvidenceProducer ──EvidenceRef (sha256 commitment)──►   │
WitnessGateAdapter ──Check (PASS/REVIEW/BLOCK)──────►   ├─ any fail    → REJECTED
PolicyEnforcer ──────Check (budget/allowlist)───────►   ├─ any missing → NEEDS_EVIDENCE
                                                        └─ all pass    → ACCEPTED
Verdict ──► ReceiptLedger (hash-chained, tamper-evident)
Dispute: objections must reference known evidence, rounds capped at 3
```

- `evidence_runtime/schema.py` — `Action`, `Claim`, `EvidenceRef`,
  `Check`, `Verdict`, `Receipt`, `Dispute`/`Objection`.
- `evidence_runtime/gate.py` — the fail-closed gate. Missing or
  unverifiable evidence is never `ACCEPTED`; tampered evidence
  (bytes ≠ hash commitment) is `REJECTED`.
- `evidence_runtime/ledger.py` — append-only hash-chained receipts;
  editing or removing history breaks `verify_chain()`.
- `evidence_runtime/witness_adapter.py` — thin adapter/interface for
  the witness PR gate (see below).
- `evidence_runtime/adapters.py` — `EvidenceProducer` and
  `PolicyEnforcer` interfaces plus thin examples.
- `evidence_runtime/cli.py` — the demo flow.

## What merged from where

This is a merge of three of ZyeL13's Python/MIT repos, adapted rather
than copied wholesale:

| Source repo | What it contributed |
|---|---|
| **deadlock** (dispute/arbiter) | Three-outcome verdict semantics, "ACCEPTED impossible with failed checks", reproducibility hash, evidence integrity fields (sha256/size/source), hash-chained audit trail, evidence-referenced objections with a round cap |
| **receipt-agent** (claim audit) | `Check(name, pass\|fail\|missing)` model, claim types (`tests_pass`/`bug_fixed`/`shipped`), fail-closed `evaluate()` shape, canonical JSON + sha256 helpers, hash-chained receipt ledger |
| **witness** (fail-closed PR gate) | Gate philosophy (infra/policy error = BLOCK, never PASS) and the PASS/REVIEW/BLOCK → pass/missing/fail mapping in `witness_adapter.py`. Witness itself is **not** copied in; it plugs in as the pre/post-action gate through the adapter interface (subprocess `witness verify`, report digest as an `EvidenceRef`) |

Note: deadlock/receipt-agent spelled the third verdict
`NEEDS EVIDENCE`; the canonical value here is `NEEDS_EVIDENCE`.

## Module adapters (not merged code)

TypeScript/Solidity/Aiken codebases stay in their own repos and plug
in through two narrow interfaces (JSON/CLI/HTTP across languages);
the runtime never imports them:

- **`EvidenceProducer`** — market-atlas / exit-protocol style: turns
  external state into hashed `EvidenceRef`s. Example included:
  `MarketSnapshotProducer`, `StaticEvidenceProducer`.
- **`PolicyEnforcer`** — agentmeter / sentinel-wallet style: budget +
  allowlist as a deterministic pre-flight check. Example included:
  `BudgetPolicyEnforcer`. The on-chain validator stays the authority;
  the enforcer can only refuse earlier, never authorise what the
  validator would reject.

## What stays separate

- **sq-alpha** — standalone by zyel's decision; not merged, not a
  consumer dependency.
- **grass** — a programming language; separate project entirely.
- **x (x-alpha)** — a consumer application; it may call the runtime
  later, the runtime never imports it.
- **market-atlas** — still actively upgraded; evidence producer via
  adapter only (see `MIGRATION.md`).

## License

MIT. See `LICENSE`. Migration/cleanup plan for the original repos:
`MIGRATION.md`.
