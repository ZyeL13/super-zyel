# Architecture — where super-zyel sits

super-zyel is not an AGI and does not claim to be one. This document maps
the project against the seven components a general cognitive system would
need, with an honest status for each: **present**, **embryo**, or **absent**.
It exists so the direction stays locked to evidence, not to ambition.

Strategy in one line: **rent the brain, own everything around it.** The
cognitive core (a frontier LLM) is a commodity that gets cheaper every
year. What a solo builder can actually own is the layer around it: memory,
verification, evidence, permissions, audit, and a learning loop that cannot
run without proof.

## The seven components

### 1. Cognitive architecture — ABSENT (rented)

Understanding new problems, forming abstractions, reasoning across domains
without templates. super-zyel has none of this and will not grow it by
stacking Python modules. It comes from whichever LLM is plugged in, and
the runtime is deliberately model-agnostic: no LLM sits in the verdict
path, so swapping the brain never changes what counts as proven.

### 2. World model — ABSENT

A causal model of how the world works: predicting consequences, testing
predictions against reality. Not present. The closest relatives in the
wider portfolio are domain-specific evidence producers (market data,
exit sizing), which observe slices of reality deterministically but do
not model it. A general world model is out of scope until there is a
concrete experiment that needs one.

### 3. Continual learning — EMBRYO

Learning new capability without retraining from zero, without forgetting
what already works. Present in miniature: the self-improvement loop
(`evidence_runtime/self_improve.py`) with a trusted eval runner
(`evidence_runtime/eval_runner.py`). A proposed skill patch is a claim;
the numbers are produced by executing the skill's hash-registered eval
suite against base and proposed content, never reported by the
proposer, and the gate recomputes the metric from per-case results and
re-scores both contents against the suite. Regression is rejected;
nothing applies without explicit human approval; every accepted change
leaves a hash-chained receipt. Trust boundary, plainly: the runner is
trusted code in this repo, so modifying runner/suite/registry is
inside the boundary; suite quality is not guaranteed by any of this.
What is missing: automatic weakness detection, richer evals than
deterministic text checks, and any learning that is not a discrete,
human-approved patch.

### 4. Reasoning & planning — ABSENT (rented, gated)

Multi-step strategy, evaluating alternatives, replanning when conditions
change. The reasoning is rented from the LLM. What super-zyel adds is the
gate around it: a plan's steps can be filed as claims, each step's
completion needs evidence, and a step without evidence is
`NEEDS_EVIDENCE`, never silently done.

### 5. Memory architecture — EMBRYO (3 of 4)

- **Episodic** — present: the hash-chained receipt ledger is an
  append-only, tamper-evident record of what was claimed, proven, and
  decided.
- **Procedural** — present: the curated skills registry (`skills/`),
  versioned and hash-verified. The big archive library stays in the
  separate `zskills` repo; only curated own skills enter here.
- **Semantic** — embryo: `evidence_runtime/memory.py` is a
  gate-judged fact store. A (subject, predicate, value) assertion is
  a `fact_asserted` claim; only ACCEPTED assertions become trusted
  facts, NEEDS_EVIDENCE assertions are stored unverified and never
  returned as trusted, REJECTED assertions are audit-trail only.
  Every fact carries immutable provenance (source, evidence hashes,
  verdict, receipt) and query never returns a bare value.
  Contradictions are kept and flagged contested, never silently
  overwritten; resolution is an explicit evidence-backed supersede,
  and superseded facts remain in the store. Confidence is derived
  from evidence kinds and distinct-source corroboration, never
  self-reported. Records are append-only hash-chained JSONL with an
  external anchor, like the ledger. Limits, plainly: provenance
  proves who asserted and what evidence was presented, not truth
  (the H4 producer-authenticity gap applies); conflict detection is
  exact subject+predicate only, no NLP entailment; evidence kinds
  are the gate's recognised kinds, no generic document kind yet.
- **Working** — absent as a component: context is whatever the host
  agent holds. A bounded, explicit working-memory format is future work.

### 6. Metacognition — EMBRYO, and the differentiator

Knowing what you do not know. Most agents hallucinate with confidence;
this runtime has a first-class verdict for calibrated ignorance:
`NEEDS_EVIDENCE`. Missing or unverifiable evidence never becomes
`ACCEPTED`, objections must reference evidence to be admitted, and
disputes are capped and recorded. Semantic memory adds exact
subject+predicate contradiction detection (contested facts, derived
confidence) in miniature. Missing: numeric confidence calibration
against outcomes, contradiction detection beyond exact matching, and
self-critique that feeds the learning loop automatically.

### 7. Grounded agency — EMBRYO

Acting in an environment and learning from outcomes. The runtime itself
does not act; adapters are the boundary (`EvidenceProducer`,
`PolicyEnforcer`, witness gate). Consumer systems (editorial engines,
market tools, spending-policy adapters) act; super-zyel judges their
claims and records the receipts. Closing the loop — outcomes flowing
back as eval evidence for skill patches — is the next real step.

## Trust & safety layer — PRESENT

Verification, evidence, permissions, audit. This is the core that exists
today and is tested: deterministic fail-closed gate, three verdicts,
hash-chained receipts, human approval for self-modification, no LLM in
the verdict path. Evidence content is schema-validated per kind (a
failed test report or a BLOCK witness report is not evidence for the
opposite claim), verdicts are HMAC-signed by the gate so the ledger
refuses verdict objects from anywhere else, and eval suites are
compute-bounded (catastrophic regex shapes are refused at parse time,
since Python's ``re`` has no timeout). Everything above is built
outward from this layer, never instead of it.

Honest limits of this layer: schema validation proves evidence is
well-formed and self-consistent, not that the producer told the truth
(a fabricated but well-formed test report still passes; authenticity
needs trusted producers, like the eval runner, per kind). The verdict
signing key is per-process, so verdicts cannot be recorded by a
different process than the one that produced them. Code that can call
the gate in-process is inside the trust boundary by definition.

## The experiment that matters

Do not chase "AGI". Run one transfer experiment and prove it with the
runtime's own gate:

1. Take one capability the system demonstrably has in one domain
   (claim verification against GitHub evidence).
2. Apply the same skill, unchanged in structure, to a different domain
   (for example bounty-report claims or market claims).
3. Measure before/after with an eval set the skill was not tuned on.
4. File the result as a claim. `ACCEPTED` only if the evidence holds.

Learning one capability, transferring it, and proving the transfer is
worth more than another agent framework. Until that experiment passes,
super-zyel is exactly what the README says: an evidence-first runtime
with a self-improvement loop — no more, and no less.
