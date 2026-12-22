# Weak labels, round 3: ScrawlD direct + combined label model (2026-12-22)

## A. ScrawlD rows in train, measured directly (`calibrate_scrawld.py` → `CALIBRATION_scrawld.json`)
230 ScrawlD contracts also CGT-labelled (clone-burned → no holdout leak). Small n, but stark:
| class | ScrawlD raw label | TPR | FPR | PPV@5% | rows in train |
|---|---|---:|---:|---:|---:|
| **Reentrancy** | RENT | 0.71 | **0.59** | **0.06** | **3,326** |
| IntegerOU | ARTHM | 0.92 | 0.55 | 0.08 | 6,414 |
| DoS | DOS | 0.21 | 0.10 | 0.10 | — |
| **DoS** | **LE (Locked Ether)** | 0.04 | 0.15 | **0.01** | — |
| TOD | TimeO | 0.25 | 0.09 | 0.13 | 804 |
| UncheckedCall | UE | 0.85 | 0.15 | 0.23 | 786 |
| AccessControl | TX-Origin | 0.75 | 0.05 | 0.46 (n=4 pos) | 189 |
**Action for local:** (1) Reentrancy train has only ~3,625 positives — measure how many are ScrawlD
RENT; at PPV ~0.06 those are ~94% wrong and may dominate what the Reentrancy head learns → drop them.
(2) `LE` (Locked Ether) mapped to DoS is a wrong mapping (PPV 0.01) → remove from DoS.
(3) ScrawlD ARTHM / TimeO → drop; UE → weight ≤0.2 with abstain.

## B. Combined label model (`label_model_weak.py` → `LABEL_MODEL_weak.json`)
L2 logistic regression over all (tool, rule) features of 9 SmartBugs-wild tools, GroupKFold by CGT
family (clones never split across folds). Combining beats single rules clearly:
| class | CV-AUC | best single rule (cons) | label model (cons PPV@5) | recall at that point |
|---|---:|---:|---:|---:|
| UnusedReturn | 0.90 | 0.28 | **0.55** | 22% |
| AccessControl | 0.82 | 0.59 | 0.48 | 30% |
| Reentrancy | 0.78 | 0.17 | **0.39** | 6% |
| TOD | 0.87 | 0.13 | **0.38** | 34% |
| DoS | 0.81 | 0.19 | **0.34** | 12% |
| IntegerOU | 0.90 | — | 0.42 | excluded (CGT property gold untrustworthy) |
So Reentrancy/TOD/DoS are not pure noise when combined — but only in the most-confident slice.

## C. Pools above threshold (whole SmartBugs-wild, CGT-labelled removed)
`ADJUDICATE_labelmodel_<class>_queue.jsonl`, ranked by score: **TOD 2,537 · AC 388 · UR 208 · DoS 190
· Reentrancy 135**. If precision held, ~960 / 190 / 115 / 65 / 50 real.

## D. Honest caveats
- **Spectrum shift:** TOD flags 5.3% of the wild population vs the 2.7–4.5% the overlap TPR/FPR
  predicts at 5% prevalence → real-world FPR is likely higher → **real precision likely lower** than
  the table. Treat weights as upper bounds until checked.
- Operating threshold picked on out-of-fold scores → optimistic; small TP counts at the chosen points
  (Reentrancy 8 TP / 0 FP).
- CGT overlap is CGT-selected; CGT IntegerOU gold is a property label.
- All pool contracts are in SmartBugs-wild (train) → train/val only, never holdout.

## E. Recommendation for release_weak_v2 (refines fix e)
Instead of dropping ALL tool-only weak positives for Reentrancy/TOD/DoS: **adjudicate a ~50 sample
from each label-model pool, measure real precision, then keep that pool at weight = measured
precision**; drop everything below threshold. Remove ScrawlD RENT/ARTHM/TimeO/LE-as-DoS. The AC pool
overlaps the tx.origin queue and the DoS pool overlaps the transfer-loop queue — dedup before
adjudicating. IntegerOU: recalibrate against the SMT/VeriSmart-witnessed set first.
