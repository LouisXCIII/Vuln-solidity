# Fix attempt: Reentrancy condition-discriminator v1 — measured on CGT

Target the measured root cause: REEN_V10 fires on ANY external call. v1 keeps a firing as
Reentrancy only if the actual condition holds: (a) a reentrancy-capable call
(`.call`/`.call.value`/`.call{`/`.delegatecall`; `.transfer`/`.send` EXCLUDED — 2300-gas
stipend can't reenter); (b) a STATE WRITE AFTER that call in the same function (CEI
violation); (c) NO nonReentrant/mutex guard. Post-filter only; VA unchanged.
`reen_discriminator_v1.py`. Eval on CGT verified Reentrancy (80 VULN / 80 SAFE):

| rule | recall | precision | FP-rate | tp/fp/fn/tn |
|---|---|---|---|---|
| BASELINE REEN_V10 (call-only) | 0.41 | 0.66 | 0.21 | 33/17/47/63 |
| DISCRIMINATOR v1 | 0.15 | 0.75 | 0.05 | 12/4/68/76 |

## What this proves
- The fix DIRECTION is right: encoding the condition removed 13/17 false positives
  (FP-rate 0.21 → 0.05) — exactly the guarded-multisig / approveAndCall FPs.
- But a SINGLE-FUNCTION syntactic check costs too much recall (0.41 → 0.15): most real
  reentrancy here has the state write in ANOTHER function (cross-function / read-only
  reentrancy), or the vulnerable write is reached via an internal call — invisible to a
  per-function regex. Precision still only 0.75, far from 98.

## Correct implementation (next)
Apply the SAME condition on the pipeline's INTERPROCEDURAL PDG slice (v11_repro.slice_at /
solidity_pdg_slicer), not raw function text: the slice already carries cross-function
state-write-after-external-call reachability + guard context. That recovers the recall the
single-function version loses while keeping the FP suppression. This is the concrete lever
to raise Reentrancy precision — and it is essentially what the learned MODEL approximates
over the slice, which is why the model (trained on the tiered GOLD, with CGT verified
negatives as controls) is the realistic path to high precision, certified on the blind
holdout. Rule-only, even condition-aware, caps well below 98% because reentrancy is an
interprocedural reachability property.
