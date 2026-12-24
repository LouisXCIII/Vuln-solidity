# Filter after the static rules: protocol, written before the new contracts are read (2026-12-23)

**Question.** Does a second step bring the pooled precision of the rule alerts to 98 %, and how many right alerts does it cost?

**Against circular proof.** The final judges are AI models, so the filter uses no language model, no definition text and no grader answer at run time. It runs the code
(`alert_filter.py`, `flow_exec.py`, and `exec_confirm.py` of PR 24 unchanged). The checks for Timestamp and TOD were adjusted on alerts that AI graders had judged, so the
development figures below are flattering; only the new contracts count.

## Development figures (AI labels, rounds already graded)
| alerts | kept by the filter | right among kept | right among all | right alerts lost |
|---|---|---|---|---|
| AccessControl + CallToUnknown, rounds 7 to 10 (check older than most of these rounds) | 417 of 764 | 410 / 417 | 709 / 764 | 299 of 709 |
| TOD, 285 alerts (tuned on them) | 132 | 131 / 132 | 262 / 285 | about half |
| Timestamp, first 333 of 583 (tuned on them) | 170 | 167 / 170 | 317 / 333 | about 47 % |

Not filtered, left out here: Reentrancy (the old re-entry check keeps 133 / 138, no better than 93.6 to 97 % without it), IntegerOU (43 / 50 among confirmed: storage is invented), DoS (few alerts).

## New contracts
- `smart-contract-sanctuary-polygon` @ 5e5bbae, `contracts/mainnet`, folders from **b0** upwards in a random order of files (seed 20261223), as many as are scanned in the time available;
  the number is reported. Unopened for all four classes. Files at an address of a held incident (PR 22) were left out before download. Files with equal text (comments and
  spaces removed) count once.
- Rules, unchanged: ctu_ac + ac_more + ac_v16 `detect` shapes of PR 24 (without CALLBACK_START and OPEN_FIXED_MINT), `time_reen_typed.py` of PR 21 (Timestamp only), `tod_typed.py` of PR 25 (without SELLER_PRICE).
- One alert per cluster (same shape, 4-gram Jaccard >= 0.5 on the function text), also no cluster with an alert graded before in the same shape. All shapes in one random order.

## Grading
- First stage: the first **100 kept** alerts of that order and the first **30 dropped** ones, mixed with at least 61 SAFE and 30 VULN decoys whose answers come from execution or a known
  edit. Opus and Sonnet, new sessions, blind to rule, filter, decoys and each other. Right = both VULN. The kit's validity rule applies.
- Second stage, 100 more kept alerts, only if the first has at most 1 wrong.
- **98 % shown** (one-sided 95 % bound): 0 wrong in 149, 1 in 236, 2 in 313. **98 % plausible, not shown:** at least 98 % right among the kept. Otherwise the filter **fails** the target.
- Also reported per class: kept / dropped, precision of both parts, the share of right alerts lost (dropped alerts judged right, scaled to all dropped).
- Nothing is changed after the scan starts. A crash fix is allowed and will be named.

## What this cannot show
AI graders can share a mistake with each other; the run cannot share it, but it has its own: storage and the answers of other contracts are made up, so a state may never occur on chain.
Whether a public function is meant to be public is not visible to a run. T1 (slippage counts as TOD) is still open with louis. "98 %" here would always mean "by AI grading".
