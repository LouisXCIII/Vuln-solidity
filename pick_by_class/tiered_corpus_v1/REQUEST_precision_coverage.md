# Request → local: precision–coverage curve of the CURRENT model (calibration only)

Goal: see where the model actually stands vs the 0.98 target — per class, at which threshold
precision reaches 0.90 / 0.95 / 0.98, and how much coverage is left there. This is a baseline on the
current model (trained on release_weak_v1, before v2 cleanup and the Phase-5 rebuild).

## Hard rules
- **Never touch the certification holdout** (CGT / Gas Gauge / reserved CTU families, any
  HOLDOUT/holdout/test/SCONE/BlockBench/CVE-holdout path, `split_assignment.jsonl`). Use the
  **val / calibration split only**.
- **Score on raw FP32 logits**, not sigmoid outputs (the earlier sigmoid-saturation finding: ranks
  collapse at logits ~12–15). Ranking by logit is monotone and safe.
- **Count by family, not by row**: one alert per family (first event / max logit), so clones and
  multi-slice contracts don't inflate counts.

## Two evaluations per class (important)
Val labels are partly weak, so precision against them is not meaningful on its own.
1. **Gold-only:** val families whose label is gold / agent-gold / witness (and verified SAFE as
   negatives). This is the number that matters.
2. **All val labels:** report for reference only, clearly marked weak.
Also report gold-only separately for **corpus-pipeline rows vs enrich rows** (or exclude enrich rows):
the enrich-row shortcut (AUC 0.991) would inflate the curve.

## What to output (per CL10 class)
For thresholds sweeping the logit range:
| field | meaning |
|---|---|
| threshold (logit) | |
| alerts | families scored ≥ threshold |
| TP / FP | against gold-only labels |
| precision | TP / alerts |
| **CP lower bound (one-sided 95%)** | Clopper–Pearson on TP/(TP+FP) — the honest number |
| recall (coverage of positives) | TP / gold positives in val |
| alert rate | alerts / all val families |
Then a summary row per class: **the lowest threshold where the CP lower bound ≥ 0.90, 0.95, 0.98**,
with recall and alert count there — or "not reached".
Also: number of gold positive and negative families in val per class (if a class has < ~30 gold
positives in val, say the curve is unreliable; CTU val is currently 0).

## Prevalence note
Val prevalence differs from the real world. Alongside precision at val prevalence, give TPR and FPR
at each summary threshold so cloud can recompute PPV at 2% / 5% / 10% prevalence.

## Deliverable
`PRECISION_COVERAGE_current_model.json` (+ a short markdown table) committed on the branch, plus:
model checkpoint id, val split hash, number of families per class. Thresholds found here are
calibration thresholds (allowed); they must NOT be re-tuned on the holdout later.
