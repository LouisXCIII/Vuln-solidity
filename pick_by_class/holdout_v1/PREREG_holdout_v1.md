# PREREG — blind-adjudication precision holdout v1

**This is the only instrument that can produce a defensible 98–99% precision claim.**
It is pre-registered: fill the frozen fields BEFORE drawing or looking at the holdout.
Deviations after unsealing invalidate the claim.

## 0. Estimand (exact wording)

> Among the detector's EMITTED ALERTS on population P at operating point θ,
> counting at most one alert per family, the fraction that an independent blind
> human adjudicator confirms as a true positive — reported as a point estimate
> and a one-sided 95% Clopper–Pearson LOWER bound.

PPV, not AP. Family = protocol/near-duplicate cluster, not address/contract.
Abstention (adjudicator "UNSURE") and detector abstention are reported in coverage,
never silently dropped.

## 1. Frozen BEFORE unsealing (do not edit after)

| field | value |
|---|---|
| classes claimed | ____ (e.g. {UnusedReturn, TOD}) |
| operating point θ per class | UR: ____  TOD: ____ (threshold/flags, exact) |
| population P | ____ (e.g. verified contracts deployed ≥ 2025-01-01, chain(s) ____) |
| population snapshot hash | ____ |
| detector build (commit) | ____ |
| alert emission file hash | ____ |
| prevalence estimate source | ____ |
| target precision | 0.98 |
| alpha (one-sided) | 0.05 single class; 0.025/class if ≥2 classes (Bonferroni) |

## 2. Sample size (derived, frozen)

Minimum ALERT families with ZERO adjudicated FP to clear LCB ≥ target:
`n0 = ceil( ln(alpha) / ln(target) )`.
- single class, alpha=.05, target=.98 → **149**
- per class, alpha=.025 (Bonferroni, ≥2 classes) → **183**
Budget for ≥0 FP: 149/236/313/386 @ 0/1/2/3 FP (single class); recompute per alpha.

## 3. Sampling design (`sample_holdout.py`)

1. Load detector alert emissions on P (one record per emitted alert).
2. Collapse to one alert per family (family key = provided cluster id).
3. **dedup_guard**: drop any family present in consolidated_v1 (train/mined) — holdout
   must be disjoint from every mined row. Abort if overlap > 0 unless explicitly waived.
4. Draw ALERT sample: all alert-families up to the frozen n0 budget (or random subset,
   seed frozen) — one unit per family.
5. Draw NON-ALERT sample from P at natural prevalence (for coverage/recall context,
   NOT for the precision numerator).
6. Assign blind UID per unit; strip source/label/detector-verdict; emit:
   - `packets/<UID>.sol` (code the human reads) + minimal context
   - `sealed_key.jsonl` (UID → family, detector verdict, provenance) — sealed, not shown
   - `assignment.jsonl` (rater → UIDs), ≥2 raters/unit for agreement

## 4. Blind adjudication protocol

- Raters are independent of the detector authors and of these corpora.
- Each rater sees ONLY the code + the class definition (DEF), returns
  {VULN, SAFE, UNSURE} + short justification. No detector output, no source label.
- ≥2 raters/unit; disagreements resolved by a third; record Gwet AC1/κ.
- Labels are gold ONLY from humans here — no LLM/tool label is gold (charter).

## 5. Scoring (`score_holdout.py`, run ONCE)

- Unseal key, join adjudicated labels.
- tp = alert-families adjudicated VULN; fp = alert-families adjudicated SAFE.
  UNSURE handled two ways, both reported: (a) worst-case FP, (b) excluded.
- precision = tp/(tp+fp); one-sided LCB = `beta.ppf(alpha, tp, (tp+fp)-tp+1)`.
- coverage = alert-families adjudicated / alert-families drawn; deployability =
  alerts/contract-scanned and median latency (from emission file).
- PASS iff LCB ≥ target for every claimed class simultaneously.
- Holdout is single-use: re-running on a tuned θ requires a NEW frozen snapshot.

## 6. What a PASS does and does NOT mean

- DOES: at θ, on P, the per-family alert PPV lower bound ≥ .98 for the claimed classes.
- Does NOT: generalise beyond P/θ; say anything about recall; license a whole-class claim.

## 7. Contamination quarantine

Every consolidated_v1 family is train/mined and is BANNED from this holdout
(enforced by dedup_guard). ScBENCH is NOT ingested and is flagged for a
SmartBugs-curated overlap check before any use anywhere.
