# Weak-label calibration — how much signal is in the ~700k weak rows? (2026-12-22)

Tool: `calibrate_weak_labels.py` → `CALIBRATION_weak_labels.json`.
Gold = CGT property labels; weak = SmartBugs-wild (ICSE'20) raw outputs of 9 tools — the tools behind
the sbwild weak rows (ScrawlD's majority vote ≈ the ">=k tools" rules). Join on address: **1,260
overlapping contracts**. These are CGT families already in train via sbwild → clone-burned → NOT
holdout-eligible → calibrating on them does **not** leak the certification holdout. SmartBugs-curated
(protected) never read.

## Method + why the bench numbers lie
Precision depends on prevalence. ScBench (51% positive) shows slither reentrancy PPV 0.85, but its
TPR 0.99 / FPR 0.18 gives **PPV 0.23 at 5% prevalence, 0.10 at 2%**. So we report TPR/FPR (Wilson
95% CI) and PPV at assumed prevalence, using the **upper-95% FPR** for a conservative weight.
Rogan–Gladen prevalence estimation was attempted and **rejected**: it returned 0% (AC/DoS) and
100% (IntegerOU/UR) — the CGT overlap is not a random sample (spectrum bias), so TPR/FPR don't
transfer to the 47k population. Prevalence is treated as unknown; weights use 5% conservatively.

## Results — conservative PPV@5% (upper-95% FPR)
| class | best weak rule | TP/pos | FP/neg | weight | verdict |
|---|---|---|---|---:|---|
| **AccessControl** | **smartcheck** | 10/23 | 7/919 | **0.59** | **KEEP** (others ≤0.26) |
| **IntegerOU** | **smartcheck** | 166/402 | 0/112 | **0.40** | **KEEP** (×exploitability; pre-0.8 only per fix b) |
| UnusedReturn | mythril / ≥3 tools | 32/208 | 8/753 | 0.23–0.28 | weak, abstain-gated |
| TOD | ≥2 tools | 20/305 | 3/294 | 0.10 | DROP |
| Reentrancy | best (osiris/oyente) | 17/136 | 19/781 | ≤0.15 | **DROP all** |
| DoS | best (oyente) | 32/214 | 71/721 | ≤0.06 | **DROP all** |
| Timestamp | — | 83 pos / 0 neg | — | — | not calibratable (no CGT negatives) |

## What this means
1. **The weak pool is mostly noise.** For DoS, Reentrancy and TOD no tool or k-of-n rule reaches a
   conservative PPV of 0.15 at realistic prevalence. Fix (e) dropping them is right; their training
   signal must come from gold / agent-gold / witness / on-chain only.
2. **Only two pairs carry real signal:** AccessControl×smartcheck (w≈0.59) and IntegerOU×smartcheck
   (w≈0.40 vs CGT's *property* label — multiply by the measured exploitability, and only pre-0.8).
3. **Most-used ≠ most precise:** slither is among the noisiest for AC/Reentrancy/UR; smartcheck is the
   most precise for AC and IntegerOU.
4. **Consistent with local's independent measurements** (AC 0.16–0.43, Reentrancy miner 0.125, FORGE
   3–19%) — two methods, same answer.

## Cheap win this unlocks
smartcheck flags **~384 SmartBugs-wild contracts as access-control** at conservative PPV ~0.59 →
**~2× the yield of the AC miner (0.31)**. Use it as a high-priority AC **adjudication queue** (for
TRAIN gold — these are in train, so not holdout). Same idea for IntegerOU×smartcheck (7,429 flagged,
filter pre-0.8 first).

## Recommendations for release_weak_v2
- Weight weak positives by the table above; DROP tool-only weak positives for DoS/Reentrancy/TOD.
- AC: keep smartcheck-flagged weak rows at w=0.59; others ≤0.26 → drop or abstain.
- IntegerOU: smartcheck-flagged w=0.40 × exploitability, pre-0.8 only.
- UR: mythril / ≥3-tools at w≈0.25 with abstain gate.
- Use weak flags as **adjudication priority**, not as labels. Tool silence ≠ SAFE.

## Caveats
Small AC positives (23) → wide TPR CI. CGT IntegerOU gold = overflow *property*, not exploitability.
Overlap is CGT-selected (spectrum bias). Covers the SmartBugs-wild tool rows (+ScrawlD by proxy), not
FORGE/mined rows (FORGE already measured 3–19% by local).
