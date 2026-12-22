# AI verdicts for the 373 review-packet samples (2026-12-22)

**These are AI labels, not human labels.** One model (`claude-opus-5-6`) judged every row. No human has checked them and no exploit
was run. `human_verdict` is empty in every row and must stay empty until a person fills it in.
Do not use these rows as independent gold or to certify the 98 % precision target.

Input: the three `REVIEW_PACKET_*.verdicts.jsonl` in `pick_by_class/tiered_corpus_v1/` on branch `claude/confident-mendel-pqksv9`.
Rows keep the input order and fields, plus `ai_verdict`, `ai_reason` (Vietnamese), `ai_model`, `label_source`, `independent_human_label`.

| File | Rows | VULN | SAFE | UNSURE |
|---|---|---|---|---|
| `AI_VERDICTS_ctu_cgt_swc112.jsonl` | 27 | 8 | 18 | 1 |
| `AI_VERDICTS_dosgas_cgt_swc128.jsonl` | 15 | 6 | 8 | 1 |
| `AI_VERDICTS_dosgas_gasgauge_runtime.jsonl` | 331 | 4 | 325 | 2 |

## Criteria
- CallToUnknown: `DEF['CallToUnknown']` in `pick_by_class/human_gold_v1/build_kit.py`.
- DoSGas: the positive rule in `tiered_corpus_v1/ADJUDICATE_dosgas_runbook.md` (loop over state an unprivileged caller can grow, no
  cap or pagination). Loops bounded by the caller's own argument are not counted, following `param_bounded_loop` in
  `CLOUD_DOS_PARAM_BOUNDED_LOOP_DEFINITION_2026-12-15.md`. Both files are on the same branch. There is no frozen DoSGas definition;
  a different choice here would change most of the 325 Gas Gauge SAFE rows.
- SAFE means "does not meet this class's rule", not "free of other bugs".

## How the rows were checked
- CGT (42 rows): source read for each row.
- Gas Gauge (331 rows): a script extracted all loops. Loops over storage were read in one representative of each group of
  contracts with the same loops; functions that push to arrays without a guard were listed by script across all 331. The files
  were not read in full.

## Check by a person first
- The DoSGas rule on caller-argument loops.
- Gas Gauge VULN `0x5c6de8`, `0x8496b5`, `0x9f49a6`, `0xb898ce`; UNSURE `0x2039f7`, `0x7cc085`.
- CallToUnknown rows 8, 13, 14, 21, 23 and DoSGas CGT row 15.

Contract source is not included. It comes from `gsalzer/cgt` (license unverified) and `gasgauge/gasgauge.github.io` (GPL-3.0).
