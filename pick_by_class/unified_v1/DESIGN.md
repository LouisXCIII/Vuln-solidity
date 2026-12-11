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

## Results (dev OOF, arm A unless noted; hold NOT yet scored)

| class | AUC (pre-0.8 / 0.8+) | best operating point (LCB target: n, P, R) | OR vote P / R | v10 label-tier rules P / R |
|---|---|---|---|---|
| IntegerOU | 0.96 (0.90 / 0.92) | **0.9: 193, P 0.94, R 0.72**; 0.8: P 0.85, R 0.86 | 0.89 / 0.68 | 0.93 / 0.62 |
| UnusedReturn | 0.91 (0.94 / 0.90) | 0.7: 65, P 0.82, R 0.38 | 0.41 / 0.60 | 0.55 / 0.54 |
| Timestamp (A) | 0.98 (0.79 / 0.99) | 0.8: 27, P 0.96, R 0.15 | 0.29 / 0.47 | 0.62 / 0.05 |
| BadRandomness (B only) | 1.00 | 0.7: 18, P 0.94, R 1.00 (n = 17) | 0.81 / 1.00 | 0.81 / 1.00 |
| TOD | 0.77 | no point reaches LCB 0.5 | 0.27 / 0.26 | 0.48 / 0.06 |
| AccessControl | 0.77 | none | 0.32 / 0.24 | — |
| Reentrancy | 0.71 | none | 0.08 / 0.71 | 0.31 / 0.20 |
| DoS | 0.57 | none | 0.13 / 0.14 | 0.50 / 0.01 |

Reading:
- **The model beats both baselines where the mechanism is local** (IntegerOU: same precision as the best rule tier at +10 points
  recall; UnusedReturn: P 0.82 vs 0.55).
- **Arm A Timestamp AUC 0.98 is a warning, not a success.** The raw Timestamp positives are mostly deadline checks (agent relabel:
  15/291 are SWC-116/120); the model learns "uses the timestamp", i.e. it reproduces the wrong labels faithfully.
- **No class reaches a provable 0.9 except IntegerOU**, and the reason is the yardstick: negatives contain real bugs
  (blind audit v2: 30/33 RET_V10_ERC20 hits on negatives are real), so a precision LCB against these labels is capped below the
  true precision. A label model cannot prove more precision than its labels allow: the label-source bottleneck, measured.

## What unblocks it (in order)

1. **Human gold**: ~60 dev + ~60 hold functions per class (IntegerOU, Timestamp, BadRandomness, UnusedReturn, AccessControl, TOD first),
   two blind raters, κ reported. It replaces the label-based precision for the gate and settles the negatives question.
2. **PU treatment of OtherLogic** (unlabelled, not negative): weight negatives by (1 − u) with u from the human negative audit.
3. **Freeze** features + model + thresholds, then score hold **once** (`--final-hold`) and write the prereg.
4. Only then: arm B vs arm A as a declared ablation; label emission into make_trainset (no P5 / T0-FORGE weights).
