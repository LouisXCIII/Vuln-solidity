# TOD_010 (SWC-114 approve-race) status — findings for local
# Source: solidity-vuln-pipeline snapshot @ c9a214c (clone, read-only). NOT the local /home/deployer tree (different machine).
# Prepared in Vuln-solidity (transport branch); destination pipeline is solidity-vuln-pipeline. No pipeline file edited/pushed.

## Answer: TOD_010 is NOT enabled in any production/comparator flag set, and it is disabled on purpose.
Evidence (snapshot @ c9a214c):
- Gate: vulnerability_analyzer.py:17  `_V4_TOD010 = os.environ.get('V4_TOD010','0')=='1'`  -> default OFF.
- `grep -rn V4_TOD010` outside the analyzer = empty: no script/env/build sets V4_TOD010=1.
- measure_rules.FLAGS_V9 (pick_by_class/rules_v10/measure_rules.py:14-15) — the flags build_kit_v7 uses to cache the v7
  comparator pids — does NOT include V4_TOD010. So TOD_010 is absent from the v7 RULE comparator AND from production.
- Reason it was disabled (comment, analyzer:17): "TOD_010 approve: INDEP-DEV CGT P 0.957 -> 0.756 -> TAT (off), handed to a
  TOD expert." Precision regressed on independent CGT data, so it was turned off pending adjudication.

## Class distinction (do NOT relabel across classes = class leakage)
- DOS_V10_APPROVE_NONZERO (rules_v10_extra.py:269-289, class 'DenialOfService'): USDT-style approve(nonzero) reverts without a
  prior approve(0). DoS/usability (CWE-400). Correctly tagged DoS. Keep as-is; per owner, gate on USDT-like-token evidence +
  external reachability, or keep disabled/low-tier until adjudicated. This is NOT approve-race.
- TOD_010 / TOD_002 (vulnerability_analyzer.py:3447 / :605, class 'TransactionOrderDependence', SWC-114 / CWE-362): allowance
  overwrite front-runnable. This IS approve-race. The precise one (TOD_010) is the disabled one; TOD_002 is a coarse regex.

## Consequence for the v7 TOD result
The v7 TOD comparator relies on TOD_002 (coarse regex, if ANALYZER_RULES_V4=1) and the tod_v2 TOD_T* rules — NOT on the precise
SWC-114 TOD_010 (disabled). So the model's TOD margin (+.212 [.071,.368]) is over a comparator that excludes the precise
approve-race rule BECAUSE that rule's independent precision was only ~0.76. Neither the model (same-model raters, 33/107 UNSURE)
nor TOD_010 (indep P 0.76) has demonstrated >=98% precision for approve-race.

## Recommendation (no quick enable)
- Do NOT enable TOD_010 just to strengthen the comparator: it was disabled for low independent precision; enabling a known-weak
  rule to move the baseline is gaming.
- To make approve-race a defensible >=98% emitter: tighten TOD_010 with AST/dataflow (approve/_approve overwriting a nonzero
  allowance with no prior zero-set, spender attacker-reachable) to restore ~0.957 precision ON INDEPENDENT data; only then enable
  via V4_TOD010 and lock an operating point through precision_gate_v8. Until then, abstain on approve-race (do not emit).
- Keep the DoS rule (DOS_V10_APPROVE_NONZERO) entirely separate; do not merge classes.
