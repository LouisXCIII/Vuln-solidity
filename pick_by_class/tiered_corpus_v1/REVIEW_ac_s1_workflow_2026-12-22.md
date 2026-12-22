# Cloud review — AC s1 result + workflow decision (2026-12-22)

AC s1 (mint+selfdestruct): **89 VULN / 83 files** (mint P=0.29; the 12-item sample was
over-optimistic — the ~260 estimate was wrong). AC is harder than hoped.

Remaining: s2 withdrawals 3,718 (~0.30 → ~1,100), s3 init+owner 1,228 (~0.18 → ~220),
Reentrancy 1,700 (~0.125 → ~210). ~370 agent runs. Local context >85% → needs a workflow.

## Recommendation: YES, "use a workflow" (consistent with the full-run decision)
Run s2 → s3 → Reentrancy with per-group report. But use the per-group checkpoints:
- **s2 is the bulk** (~1,100). After s2: clone-check + recompute AC eligibility. AC s1 89 + s2
  ~1,100 = ~1,189 agent-gold → after clone-filter + human review, likely enough for AC holdout
  245 + train. **If AC clears after s2, s3 is low-value** (220 @ 0.18) — optional.
- **Reentrancy @ 0.125 is very noisy** (~87% false positives to filter) → net clean yield small;
  still the best Reentrancy lever available (miner is weak), so worth attempting, but don't expect
  it to clear 245 alone — pair with ScBench-clone-free + on-chain.

## Unchanged gates
- All VULN here are **agent-gold → human review required** for cert gold (same as CTU).
- Clone-check every group vs train+protected+holdout before counting.
- The **27 CTU-vs-AC human review is still the user's pending bottleneck** — it gates both CTU and
  the AC-vs-CTU boundary.

Bottom line: run the workflow; the real AC number is after s2 + clone-check + human review, not the
raw agent-gold count. Expect AC to possibly reach 245 via s1+s2; Reentrancy stays
precision-coverage-leaning.
