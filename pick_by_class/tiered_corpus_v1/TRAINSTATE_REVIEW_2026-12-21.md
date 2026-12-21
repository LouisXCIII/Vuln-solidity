# Review of the current train/val state (local counts, 2026-12-21)

Train 750,398 slices / val 38,102. Confirms some good news and surfaces four flags that must be
fixed before training/certification. Gold-family counts match FINAL_SUPPORT.

## Good news confirmed
- **CGT-in-train is tiny** (IntegerOU 584, DoS 225, UR 242, Timestamp 237, TOD 35, AC 15, Reen 63,
  CTU 0 ≈ 1,401 lines). So **Action 2 (remove CGT from train/val) costs ~nothing** — do it; the
  risk is only the clone-closure near-dup trap, not the loss.
- Gold at **K=7 → threshold 245**: **TOD 428, DoS 344, DoSGas 331, UnusedReturn 311 PASS**;
  **Reentrancy 257 PASS at K=7** (≥245; it only fails if K=10→263). IntegerOU/CTU conditional.

## FLAG 1 — CTU training is 68% synthetic, and CTU val = 0 positives  (blocks CTU)
- CTU train positives 4,585 = **3,132 guard-removed mutants (synthetic) + ~1,450 real**. Synthetic
  injection violates the no-synthetic-in-train/gold rule and teaches an artificial "missing guard"
  pattern — dangerous for a precision model that must generalize to real call-to-unknown.
- **CTU val = 0 positives** → the CTU threshold cannot be calibrated at all.
- Fix: source CTU train+val positives from the **real** pool (the ~1,450 real + the 1,332-file
  agent-gold set after human review + clone-dedup); **drop or hard-down-weight the 3,132 mutants**,
  and never let a mutant reach gold/holdout. Put real CTU positives into val so a threshold exists.

## FLAG 2 — TOD is negative-starved (train neg 1,325, val 171/265)
- TOD positives are fine, but corpus negatives are masked (w_weak=0) → only 1,325 train negatives.
  Precision/FP for TOD can't be estimated from this. Fix: **unmask TOD corpus negatives** (give
  weight) or mine verified TOD negatives, same as the Timestamp-negative recovery.

## FLAG 3 — label-head granularity: DoS+DoSGas and UR+UncheckedCall are MERGED
- The trainer rows read "DoS (+DoSGas)" and "UR (+UncheckedCall)". Certification is **per CL10
  class** — DoSGas gold (331 runtime) and the per-class 98% claim need **DoSGas scored separately
  from DoS**, and UncheckedCall separately from UnusedReturn. If the model only has merged heads,
  a per-class DoSGas/UncheckedCall precision cannot be certified. Fix: confirm scoring has
  **per-class heads matching the CL10 classes being claimed**, or restate the claim at the merged
  granularity (then DoSGas can't be its own certified class).

## FLAG 4 — Reentrancy dropped 5,681 → 4,443 after the 17-Dec leak fix
- Expected (leakage removal), not a regression. Gold 257 still PASSES at K=7 (245). The low train
  slice count is fine; the gold-family count is what gates certification.

## Net effect on the 7-class claim (K=7, threshold 245)
| class | gold | status |
|---|---:|---|
| TOD | 428 | PASS |
| DoS | 344 | PASS |
| DoSGas | 331 | PASS (needs separate head — FLAG 3) |
| UnusedReturn | 311 | PASS (needs separate head — FLAG 3) |
| Reentrancy | 257 | PASS |
| IntegerOU | 89 (+485 CVE if verified) | PASS only with CVE spot-check |
| CTU | 1,332 agent-gold (upper bound) | PASS only after human review + drop mutants + add val pos |
| AccessControl | 107 | abstain / precision-coverage |
| Timestamp | 6 | abstain / precision-coverage |

So **4 solid + Reentrancy = 5 ready**, IntegerOU and CTU conditional (CVE spot-check; CTU
de-mutant + review + val). The two blockers to actually hitting "98% on 7" are **FLAG 1 (CTU
synthetic+val)** and **FLAG 3 (head granularity)** — fix both or the 7-class claim shrinks.
