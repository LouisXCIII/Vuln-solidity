# Prediction for wave 2 (DoS `param_bounded_loop`): written BEFORE any wave-2 item is sampled or rated (cloud, 2026-12-15)

NOT FOR RATERS: do not put this file, or its numbers, in any batch folder or DEFINITIONS (anchoring). Evidence: ROOTCAUSE_LEDGER
G99. Definition of the tag: CLOUD_DOS_PARAM_BOUNDED_LOOP_DEFINITION_2026-12-15.md.

## Prediction (wave-2 DoS items, agreed plus third rater, QC excluded; UNSURE reported, not counted as VULN or SAFE)
- P1: the VULN rate of `param_bounded_loop` items is at most 0.10.
- P2: it is lower than the VULN rate of the other loop-tagged DoS items (`push_payment_loop` / `unbounded_loop_gas` without
  `param_bounded_loop`), one-sided Fisher exact, p < 0.05.

## Decision, fixed now
- **Confirmed:** P1 and P2 hold, with at least 30 labelled `param_bounded_loop` items.
- **Refuted:** the VULN rate is 0.25 or more, or its one-sided 95% Clopper–Pearson lower bound is above 0.10.
- **Underpowered:** fewer than 30 labelled items.
- Anything else: inconclusive. No re-cut of tags after labels are seen.

## Also report
- the UNSURE rate of the tag;
- every VULN item with the evidence its note names (keeper path, stuck shared state, or a distribution others rely on);
- the DoS / DoSGas labels of the 363 old positives that carry the tag, if the trainset rows can be tagged.

## Caveat
The SAFE clause is partly definitional (DEF already excludes reverts that only hurt the caller). The informative part is the
VULN exceptions and the UNSURE share.
