# Cloud review — AC/Reentrancy mining + source sweep (local, 2026-12-22)

## Findings confirm the strategy
- **3 new public sources = dead ends** (SmartBugs2.0=Salzano/protected; CVE-SC=IntegerOU/VeriSmart
  overlap; BadRandomness=regex off SmartBugs-Wild already in corpus). Confirms: old public corpora
  are saturated into train — stop chasing them.
- **On-chain 2024: 57 verified, ~14 CL10 (7 Reen, 5 AC, 2 CTU) — ~a dozen/year.** Real but THIN.
  Over 2024–26 maybe ~40 CL10 families. A supplement, NOT enough alone to lift Reen/AC to 245.
- **AC miner v2 + blind-rating: P=0.31, ~1,850 real AC VULN expected.** This is the PRIMARY AC
  lever (far bigger than on-chain's 5/yr). Mechanism-mined, likely clone-free vs train.
- **Reentrancy mining is hard** (v1 0.125, v2 lost reals); v3 (NFT-callback-before-flag/limit)
  running. If v3 is also low-P, Reentrancy stays reliant on ScBench-clone-free (13) + thin on-chain.

## On the AC adjudication plan — approve, but STAGE it (cost discipline)
Yield-order is right (highest-precision first). But run it in stages with a clone-check gate so you
don't burn the expensive part needlessly:

1. **Mint + selfdestruct (377 → ~260 VULN agent-gold): run now.** Then **clone-check vs train** and
   recompute AC holdout-eligibility. Current AC eligible = 23. If ~260 (minus clones) lands AC at
   **≥245, AC HOLDOUT IS DONE from the cheap batch alone** — and the 4,330-withdrawal / ~200-batch
   run is NOT needed for holdout.
2. **Withdrawals (4,330, ~200 batches): run ONLY as far as needed**, and for TRAIN signal, not
   holdout, once holdout clears. Stop criteria: (a) AC holdout ≥245 clone-free, AND (b) AC train has
   enough measured-precision positives for the abstain-gated head. Report per batch (as planned);
   **stop at the first batch where both hold.** Likely a handful of batches, not 200.

## Two caveats
- **Agent-gold ≠ cert gold.** The mint/selfdestruct VULN are blind-LLM-rated → still need **human
  review** to count as certification gold (same gate as CTU). Factor that; the 260 become cert gold
  only after a review sample, like the 1,115 CTU clusters.
- **Clone-freeness is the real test.** AC was clone-burned (23). The mined AC must be checked
  clone-free vs train before counting — if the miner drew from a corpus already in train, the lift
  shrinks. Verify before committing the 200-batch spend.

## Recommendation
Run **mint+selfdestruct now → clone-check → recompute AC eligibility**. Decide the withdrawal spend
on that number, not up front. Let Reentrancy v3 finish; if low-P, accept Reentrancy as
precision-coverage + on-chain top-up rather than forcing a miner. On-chain: keep fetching 2024–26
(AC+Reen) as a steady supplement, but it won't carry a class alone.
