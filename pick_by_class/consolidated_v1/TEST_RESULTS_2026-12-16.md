# Pipeline tests on consolidated_v1 — real labels (non-LLM gold) — 2026-12-16

Detector = `vulnerability_analyzer.py` (ANALYZER_RULES_V4 + RULES_*_V2 + RULES_V10),
run via `run_tests.py`. Two tests with real labels; NEITHER is the blind prevalence
holdout (see `../holdout_v1/`). Coarse = alert class appears anywhere in the file
(upper bound on true span-level recall).

## A) RECALL on DeFiHackLabs exploit-confirmed positives (74 incidents, file-level)

| class | recall | n |
|---|---|---|
| CallToUnknown | 1.00 | 11 |
| IntegerOU | 1.00 | 3 |
| TOD | 1.00 | 3 |
| DoS | 1.00 | 1 |
| Reentrancy | 0.57 | 30 |
| AccessControl | 0.38 | 26 |
| **overall** | **0.61** | **74** |

(AccessControl is emitted by VA as `WeakAccessMod`; an earlier 0/26 was a
class-name mapping artifact, corrected here to 10/26.)

- Even at the generous FILE level the detector misses ~39% of real exploits overall;
  the two biggest classes are the weakest (Reentrancy .57, AccessControl .38). True
  span-level recall is ≤ these numbers.

## B) FIRING PRESSURE / FP proxy

- On exploit victims: **mean 23.2 detector-alerts per contract** (median 14, max 163).
- On 200 MSC audit-VERIFIED non-vulnerable functions: **3%** raise ≥1 detector-alert
  (CallToUnknown 6, Reentrancy 2) — but these are tiny out-of-context functions, a
  weak negative set.

## What these runs prove

1. The pipeline runs end-to-end on the consolidated corpus and emits class-tagged alerts.
2. **The precision problem is concrete, not abstract:** ~23 alerts fire on a real
   victim contract while only ~1 is the true mechanism, so naive per-alert precision is
   a few percent. High precision exists ONLY at a narrow, selective operating point —
   which is exactly what `holdout_v1` is built to measure under blind adjudication.
3. Recall has real holes (Reentrancy, AccessControl) that the positive corpus
   (consolidated_v1 train candidates) is meant to close.

NOT proven: any PPV/precision number. Firing-rate on out-of-context functions is not a
prevalence-representative PPV. Use `holdout_v1` for a defensible precision claim.

## C) Function/span-level PRECISION proxy (`span_precision.py`)

Ground truth = exploited function (spans[].fn + entry_functions) + incident class.
An alert is a strict TP iff it fires on a true exploited function AND its class matches.
71 incidents scored, 1705 detector alerts.

| metric | value |
|---|---|
| P_fn (alert on an exploited function, any class) | 329/1705 = **0.193** |
| P_strict (exploited function AND matching class) | 57/1705 = **0.033** |
| per-contract P_strict (mean / median) | 0.056 / 0.000 |

Per-class P_strict (strict TP / alerts emitted for that class):

| class | P_strict |
|---|---|
| AccessControl | 7/29 = **0.241** |
| Reentrancy | 19/110 = **0.173** |
| CallToUnknown | 24/358 = 0.067 |
| TOD | 2/112 = 0.018 |
| IntegerOU | 4/325 = 0.012 |
| DoS | 1/259 = 0.004 |
| UnusedReturn / Timestamp / DoSGas | 0 |

### Operating-point lever test — confidence is ANTI-calibrated

| selector | P_strict |
|---|---|
| all alerts (≥MEDIUM; none are LOW) | 57/1705 = 0.033 |
| HIGH confidence only | 4/306 = **0.013** |

Filtering to HIGH confidence **lowers** precision. HIGH-confidence alerts concentrate
in the noise classes (DoSGas/UnusedReturn/Timestamp, all 0%), while the classes with
the best raw precision (AccessControl, Reentrancy) have almost no HIGH-confidence
alerts (AC 0/1, Reentrancy 0/8).

### Conclusions (measured, actionable)

1. At the default all-rules operating point, raw per-alert precision is ~3% strict /
   ~19% loose — a conservative UNDER-estimate (only the exploited function is labelled).
2. **VA's `confidence` field cannot be used as the operating-point lever to 98%** — it
   is anti-correlated with true precision here. A high-precision point must come from
   class/pattern-specific selection or the learned model, NOT confidence thresholding.
3. AccessControl (.24) and Reentrancy (.17) are the only classes with enough raw signal
   that a selective operating point could plausibly climb toward high precision; these
   are the right first targets for the blind holdout in `../holdout_v1/`.
4. The dataset is not the blocker to precision; the operating-point selector is. The
   consolidated corpus' job is to TRAIN a better selector + raise recall; the holdout's
   job is to certify the resulting operating point.

## D) Per-pattern_id precision (`pattern_precision.py`) — can rule-selection reach 98%?

Top patterns by P_strict (n≥5 alerts), 74 incidents, 87 distinct pattern_ids fired:

| pattern_id | P_strict | tp/n | #incidents | class |
|---|---|---|---|---|
| REEN_V10_R1@typed.state_user | 0.600 | 3/5 | 1 | Reentrancy |
| REEN_014 | 0.364 | 4/11 | 3 | Reentrancy |
| REEN_V10_R1_ADM@typed.admin | 0.333 | 3/9 | 1 | Reentrancy |
| REEN_V10_CALLONLY | 0.182 | 2/11 | 1 | Reentrancy |
| ACC_V10_FROM | 0.143 | 1/7 | 1 | AccessControl |
| CTU_010 | 0.103 | 3/29 | 3 | CallToUnknown |
| CTU_002 | 0.073 | 19/260 | 4 | CallToUnknown |
| INT_008 | 0.033 | 2/61 | 1 | IntegerOU |
| … high-volume, ~0 precision … | | | | |
| DOS_V10_PUSH_OTHER | 0.000 | 0/152 | 0 | DoS |
| RET_002 | 0.000 | 0/131 | 0 | UnusedReturn |
| SEM_INT | 0.000 | 0/113 | 0 | IntegerOU |
| TIME_003 | 0.000 | 0/100 | 0 | Timestamp |

Selector "keep pattern_ids with P_strict ≥ 0.5 (n≥5)" → **1 rule**, pooled P 3/5 = 0.600,
incident recall **1/74 = 1%**.

### Decisive conclusion

There is **no rule-selection operating point in the current ruleset that reaches high
precision at usable coverage**. The best patterns are simultaneously low-precision and
low-coverage; the high-volume patterns are near-zero precision (the noise firehose).

Two compounding truths:
1. Rule selection / confidence thresholding **cannot** get the current analyzer to 98%.
   A high-precision selector must be LEARNED (model on consolidated_v1) or come from
   per-pattern redesign — then certified on `holdout_v1`.
2. This proxy is itself conservative (credits only the exploited function), so it
   cannot be the precision number of record. That is precisely why the blind, prevalence
   holdout is the only defensible instrument. Focus classes: Reentrancy (REEN_014 /
   REEN_V10_R1 family) and CallToUnknown (CTU_002/010), which carry what signal exists.
