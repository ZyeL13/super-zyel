# super-zyel — no receipt, no claim

Zyel's super agent, built evidence-first. Its core is
**evidence-runtime**: every agent action carries evidence,
passes a deterministic **fail-closed gate**, and leaves a
**hash-chained receipt**. Exactly three verdicts — `ACCEPTED`,
`REJECTED`, `NEEDS_EVIDENCE` — and no LLM anywhere in the verdict path
(an arbiter may explain a verdict afterwards; it cannot override a
deterministic check).

```bash
python3 -m evidence_runtime               # claim demo
python3 -m evidence_runtime improve-demo  # self-improvement loop demo
python3 -m pytest                         # test suite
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
- `evidence_runtime/cli.py` — the demo flows.
- `evidence_runtime/self_improve.py` — the self-improvement loop
  (below).
- `skills/` — curated own skills + hash registry (see
  `skills/README.md`). The big archive library stays in zskills; it
  is not imported wholesale.

## Self-improvement

Super-zyel may propose changes to its own skills, but a skill patch
is a claim, judged by the same fail-closed gate as everything else.
Skills are instructions the agent will follow, so they are treated
like code: audited, versioned, hash-registered — never auto-applied.

```
agent weakness ──► SkillPatchProposal (rationale + proposed SKILL.md)
                   + eval evidence {metric, before, after, n} hashed
                        │
                   gate.evaluate()
                        ├─ no eval evidence     → NEEDS_EVIDENCE
                        ├─ regression / base-hash drift /
                        │  tampered evidence    → REJECTED
                        └─ improvement, checks pass → ACCEPTED
                                                        │
                              explicit human approval ──┤ (required;
                              no auto-apply path)       ▼
                   apply: write SKILL.md, bump version, update
                   registry hash, append hash-chained receipt
```

`ACCEPTED` means "the evidence supports this patch", not "applied".
`apply_proposal()` refuses without `human_approved=True`, refuses a
non-ACCEPTED verdict, and refuses if the skill drifted from the
proposal's base hash since evaluation. Run it:
`python3 -m evidence_runtime improve-demo` (on a scratch copy; the
committed skill is never mutated by the demo).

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
