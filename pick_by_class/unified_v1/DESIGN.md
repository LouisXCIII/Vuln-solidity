# unified_v1 — one rule set + one label-model program (2026-12-11)

Combines this machine's rules v10 (clean-label scoring, error ledgers, blind audits) with what is reusable from the two cloud
branches: the callee-provenance code of rules_v11 (`rules_v11_import/ctx_provenance.py`, copied unchanged, measured locally) and
the tiered-emission idea of sigmine. The cloud branches' **numbers** are development numbers only: their measurement sets overlap
train or sealed data (peer review 2026-12-11), so none of them is evidence here and nothing is fitted on their benchmarks.

## Files

| file | role |
|---|---|
| `features.py` | per-function **mechanism** features: v10 rules (`R:`), Reentrancy call kind/target (`RK:`), security Slither detectors (`S:`), callee provenance (`P:`, G67 code), context predicates (`C:`). No tokens. |
| `train_label_model.py` | one binary model per class (L2 logistic regression or HistGradientBoosting, chosen by dev OOF average precision); family-hash folds; thresholds from the Wilson LCB of OOF precision; tiers LABEL / REVIEW / ANCHOR; arms A (main) and B (declared ablation); era-stratified AUC; `--final-hold` scores hold once. |
| `build_ruleset.py` → `RULESET_v1.{json,md}` | the unified rule registry: class, tier (LABEL-CANDIDATE / ANCHOR / ANCHOR-UNPROVEN / OFF), dev TP/FP, blind-audit precision, learned weight. |
| `out/<arm>/` | `REPORT.md`, `report.json`, `labels.jsonl.gz` (tiered labels; dev rows carry OOF scores), `weights_<class>.tsv`. |

## Why this design (each point answers a measured failure)

1. **Supervised per-class model instead of voting.** OR voting gives every rule one vote (precision 0.08–0.41 here). Dawid–Skene
   assumes conditionally independent rules; ours share atoms, and correlated copies drive its posterior to 1.000 (peer simulation).
   A supervised fit learns each rule's weight jointly.
2. **Mechanism features only.** Text features learn era vocabulary (C-view INDEP72 AUC 0.235). Reading the arm-A weights found
   four shortcut features, now removed: `C:nopragma` (IntegerOU 89 pos / 3 neg = CVE snippets, a source marker), `S:_covered`
   (Slither compiled the file = audit source), non-security Slither lint (dead-code, naming-convention), length buckets.
   `C:pre08` is kept for IntegerOU only, where it is causal (a wrap needs < 0.8).
3. **Abstention.** A class emits LABEL only above the threshold where the Wilson 95% LCB of OOF precision reaches the target;
   otherwise it emits nothing as a label (REVIEW / ANCHOR only).
4. **Two arms.** A = the dataset's labels (human sources; main). B = agent relabels (LLM verdicts; declared ablation only, until the
   user decides or a human sample shows agreement).

## Review round 1 (peer data/ML lead, 2026-12-11) — all seven points applied

1. **Hold is not fresh** for rule-derived choices (hold numbers reported since 12-07; rules changed after). `--final-hold` is now
   `--dev-look-hold` and is labelled a development look. The real gate is a new human-gold hold (positives + negatives) from
   never-inspected families, then the PROTECTED one-look.
2. Every precision is **label-agreement**, not true precision; the tier is **LABEL-AGREE**, and nothing is label-grade before human gold.
3. RULESET tiers come from **arm A** (dataset labels); arm B (agent relabels) is shown beside and never sets a tier. RAND_001 → REVIEW
   (17/0 on agent labels, blind audit 0.33). BadRandomness is marked ablation-only (it exists only through the agent relabels).
4. **Threshold optimism removed**: tau chosen on dev folds 0-1, all reported numbers are fold 2; min support 30.
5. **IntegerOU era guard**: tau must be reached on pre-0.8 rows alone; no IntegerOU tier on 0.8+ code without unchecked / assembly /
   explicit downcast (new feature C:downcast). Fold-2 pre-0.8 and 0.8+ numbers are reported separately.
6. **Negatives**: `--neg-mode full | half (OtherLogic weight 0.5) | exclude_hit (OtherLogic rows hit by a rule of the class left out
   of training)`; the evaluation set is always the full set. The three modes give near-identical results (table below).
7. **Feature provenance** (what each feature family was developed on):

| family | developed on | PROTECTED exposure |
|---|---|---|
| `R:` v10 rules | this trainset, dev folds; hold folds seen since 12-07 | none (sealed sets never read by the harness) |
| `RK:` call kind/target | v10 reentrancy module, same as above | none |
| `S:` Slither detectors | stock Slither 0.11.6, not tuned | none |
| `P:` callee provenance | rules_v11 G67 (cloud): cve_v1, SmartBugs, Salzano, **DAppSCAN** (whose measured corpus contained sealed_test_v2) | **cannot be ruled out** → `--no-prov` ablation reported |
| `C:` context predicates | written here 2026-12-11 from the SWC definitions, before any fit | none |

## Results after review round 1 (arm A, neg-mode full; tau on folds 0-1, numbers on fold 2; label-agreement)

| class | OOF AUC (pre-0.8 / 0.8+) | AUC without P: | fold 2 at LCB 0.9 | fold 2 at LCB 0.5 | OR fold 2 | rule tier fold 2 |
|---|---|---|---|---|---|---|
| IntegerOU | 0.97 (0.90 / 0.95) | 0.98 | n 21, agree 1.00, R 0.29 | n 118, 0.38, R 0.62 | 0.88, R 0.69 | **0.96, R 0.62** |
| UnusedReturn | 0.91 (0.94 / 0.90) | 0.90 | — | n 43, 0.63, R 0.47 | 0.40, R 0.55 | 0.55, R 0.48 |
| Timestamp | 0.98 (0.79 / 0.99) | 0.97 | — | n 69, 0.59, R 0.80 | 0.26, R 0.55 | 0.60, R 0.06 |
| TOD | 0.78 | 0.79 | — | — | 0.19, R 0.23 | 0.36, R 0.05 |
| AccessControl | 0.77 | 0.80 | — | — | 0.35, R 0.26 | — |
| Reentrancy | 0.72 | 0.68 | — | — | 0.08, R 0.61 | 0.35, R 0.33 |
| DoS | 0.57 | 0.57 | — | — | 0.14, R 0.13 | 0.67, R 0.02 |

Negative modes (full / half / exclude_hit): within ±0.05 AUC on every class; same operating points. Arm B: every class abstains
at LCB ≥ 0.5 on fold 2 (10–20 positives per fold are too few to certify a threshold).

**Reading after the stricter protocol:** with the current labels the supervised model **does not yet beat the fixed rule tier**
where one exists (IntegerOU rule tier: agreement 0.96 at recall 0.62 on fold 2, no threshold to choose; the model needs ~20 fold-2
positives per class to certify anything). Its value is the ranking (AUC 0.77–0.97) for REVIEW queues and for classes without a
rule tier. Both conclusions wait on human gold; nothing here is a label-grade claim.

## What unblocks it (in order)

1. **Human gold**: ~60 dev + ~60 hold functions per class (IntegerOU, Timestamp, BadRandomness, UnusedReturn, AccessControl, TOD first),
   two blind raters, κ reported. It replaces the label-based precision for the gate and settles the negatives question.
2. **PU treatment of OtherLogic** (unlabelled, not negative): weight negatives by (1 − u) with u from the human negative audit.
3. **Freeze** features + model + thresholds, then score hold **once** (`--final-hold`) and write the prereg.
4. Only then: arm B vs arm A as a declared ablation; label emission into make_trainset (no P5 / T0-FORGE weights).
