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
