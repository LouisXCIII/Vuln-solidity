# Cloud review — train state after CGT+witness leak-block (local, 2026-12-21)

release_weak_v1: train 707,775 / val 36,115, no test split. Clean of holdout leakage but NOT
train-ready (v2 fixes + corpus-pipeline rebuild pending). Cloud read:

## The enrich-shortcut finding is correct and critical
CTU = 100% enrich lines (no edges), TOD ~30%, Reentrancy ~20%. A model trained on these learns
**how the row was built**, not the bug (a construction artifact the earlier audit measured at
bag-of-token AUC 0.991). This is real leakage. **Phase-5 rebuild through the corpus pipeline is
mandatory** — without it the model cheats and any precision number is meaningless. Good catch.

## v2 will shrink AC/DoS/Reentrancy/CTU positives — and that is CORRECT, not a loss
- Drop 3,099 CTU mutants → CTU ~1,430 real (synthetic never trains a precision model).
- (b) −~13k IntegerOU 0.8+ non-unchecked → those are compiler-prevented false positives.
- (e) AC/DoS/Reentrancy keep only measured-precision labels → big drop, because most current
  positives are **unmeasured weak labels** (the AC weight implied P≈0.99 vs measured 0.16–0.43).
**Removing unmeasured/false positives raises precision.** A smaller, honest positive set beats a
large, overconfident one. The abstain gate covers classes left with little signal.

## The "5,000 positives per class" target should be retired
That was always the wrong frame. For a 0.98-precision tool the targets are (a) enough **witnessed/
measured** training signal + abstain, and (b) enough **blind-holdout-eligible gold** to certify
(245 family-wise). 5k CLEAN positives simply do not exist in public data for the rare classes
(proven: CVE 568→1 SWC-112, etc.). Chasing 5k weak inflates counts and destroys precision.

## Where certification actually stands (holdout-eligible, clone-free)
- **IntegerOU 427 families, later counted as 186 independent clusters — does not reach 245**
  (corrected 2026-12-22; see "Correction: IntegerOU" in `REVIEW_postmerge_eligibility.md`).
- **DoSGas 202 families, later counted as 69 independent clusters** → not close to 245 (corrected
  2026-12-22; see `../ai_verdicts_integerou_v1/README.md`).
- **CTU 16 + 1,115 agent-gold clusters** → certifiable ONLY if human review promotes them (yours).
- **DoS 112 / TOD 92 / UncheckedCall 52 / Reentrancy 34 / AC 23 / Timestamp 11** → clone-burned
  from the old corpora; **the only lever is fresh 2024+ on-chain victims** (lever C, approved).

## Honest bottom line
Near-term, **no class certifies 0.98 for sure** (corrected 2026-12-22): IntegerOU and
DoSGas lack independent clusters with labels that hold, CTU needs review;
the other five rise only as the on-chain fetch delivers. That is **0 now, more only if
those conditions are met** — still far more credible than a "0.98 on all 10" claim that
no public data supports. The number is final only at the Phase-7 blind holdout, on the rebuilt set.

## Go
Proceed: v2 fixes + abstain gate + weight recalibration → Phase-5 corpus rebuild (kills the enrich
shortcut) → real CTU into val by cluster. In parallel: on-chain fetch (AC+Reentrancy first) +
human review. Re-run holdout-eligibility on the rebuilt set; that table sets the final K.
