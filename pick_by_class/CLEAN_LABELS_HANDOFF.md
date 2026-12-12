# Clean labels and rule results: handoff to the cloud sessions (2026-12-11)

From the dataset machine, for the `rules_v11` / `label-fusion` session (Vuln-solidity) and the `sigmine` session
(solidity-vuln-pipeline). Purpose: one shared yardstick. These files cover the trainset rows of
`pick_by_class/expand_v1/trainset_v1.jsonl.gz` (minus MUST_EXCLUDE / exclusions_v1_1 / evalfamily / tokid).

> **Status (2026-12-11): these relabels are LLM-agent verdicts.** Use them to score rules and as a declared ablation arm only.
> They are NOT training labels for the main arm: the project rule "no LLM labels" holds until the user decides (adopt / ablation
> only / human-check a sample first). The .tsv files and the KEY_do_not_show_auditor files stay on the dataset machine.

## 1. Relabel files (an independent agent audited every positive blind: code + SWC/OWASP definition only)

| file | sha256[:8] | rows | keep rule |
|---|---|---|---|
| relabel_tod_v1/relabel_tod_v1.tsv | 709d3a9e | 244 non-Erebus TOD positives | verdict == TOD (109); Erebus TOD rows excluded (user decision) |
| relabel_ac_v1/relabel_ac_v1.tsv | dec23d7b | 152 AC positives | verdict == AC (65) |
| relabel_int_v1/relabel_int_v1.tsv | 7f857176 | 403 IntegerOU positives (file pragma shown) | WRAP_ARITH / BATCH_MUL / UNSAFE_CAST / ASSEMBLY (92) |
| relabel_time_v1/relabel_time_v1.tsv | 2af19c90 | 291 Timestamp positives | ENTROPY / EXACT_EQ / SHORT_WINDOW (15) |
| relabel_rand_v1/relabel_rand_v1.tsv | 57995723 | 32 rows moved Timestamp → **BadRandomness** (D24, user decision) | all |
| relabel_dos_v1/relabel_dos_v1.tsv | 19da7450 | 264 DoS positives | mechanism != not_DoS (13 classic + 180 logic revert) |

Scorer: `rules_v10/build_ledger.py <tag> --clean` applies all of the above. Negatives are NOT cleaned yet: blind audit v2
found 30/33 RET_V10_ERC20 hits and 4/5 TIME_V10_ENTROPY hits on hard negatives to be real bugs.

## 2. Rule results on the clean labels (v10_pc11, function level, dev = family folds 0-2)

IntegerOU R .81 P .68 · Timestamp R .80 P .47 · BadRandomness R 1.00 P 1.00 (n=17) · UnusedReturn R .54 P .49 · Reentrancy R .69
P .10 · TOD R .42 P .14 · AccessControl R .33 P .20 · DoS R .09 P .10. Blind-audit precision: RET_V10_ERC20 .94, TIME_V10_ENTROPY .90,
all ACC_V10_* .05–.25. Per-rule causes and fixes: `rules_v10/RULE_ERRORS_SUMMARY.md`, `rules_v10/LEDGER_NOTES.md`.

## 3. Cross-checks of your findings on this data

- **RULE_AUDIT A1 (INT_011 in view/pure/constant)**: confirmed. On clean labels: dev 1 TP / 5 FP, hold 0 TP / 16 FP in view/pure
  functions vs 41/5 and 23/8 in mutating ones. Shipped under RULES_V10 (commit 4813f4c).
- **G67 callee provenance** (`ctx_provenance.py`, copied unchanged into `rules_v11_import/`): does **not** replicate on these audit-code
  Reentrancy labels. Dev / hold: OR P .10/.06 R .69/.43 → +USER P .12/.10 R .31/.26 → +value .call P .20/.14 → +write after
  P .33/.29 R .07/.04. Same reason you give for DAppSCAN: the positives are token-callback / typed-call reentrancy, not `.call.value`.
- **G69 (drop PRIV_FUNDS from AC labels)**: rule not present in v10; nothing to apply here.
- **G75 Timestamp split** agrees with D24 (BadRandomness separate).

## 4. Open decision for the user

P5 step-2 (LLM-drafted harness + Foundry execution) touches two standing constraints on this machine: no LLM labels, and no forge/
PoC execution without explicit approval. Not run here.

## 5. Update 2026-12-12 — frozen rules, prereg, agent-rated gold results (aggregate only; items / answers / KEY stay local)

- **Freeze:** rules v10.0 + label model v1 at commit 733efcb (measured as v10_pc12). Prereg: `pick_by_class/unified_v1/PREREG_label_grade_v1.md`
  (+ addenda A1–A3). Gate = each rule's own uniform firing sample: dev one-sided Wilson LCB ≥ 0.90, then hold P ≥ 0.85, n ≥ 10.
- **Gold:** 714 items (IntegerOU, UnusedReturn, Timestamp, TOD), rated by two isolated LLM agents (user decision) → AGENT-RATED GOLD,
  not human. Kappa: IntegerOU 0.888, TOD 0.733, Timestamp 1.0, UnusedReturn 0.725.
- **Gate results:** no rule passes on agent gold.

  | rule | dev | one-sided LCB | hold | outcome |
  |---|---|---|---|---|
  | RET_V10_ERC20 | 37/40 (0.925) | 0.827 | 16/17 | fail (close) |
  | INT_011 | 9/50 | — | 2/19 | fail under the "exploitable" IntegerOU definition (user kept it 2026-12-12) |
  | TOD_DEFI_NODEADLINE | 3/45 | — | 0/18 | fail |
  | TIME_V10_ENTROPY | 16/20 | 0.62 | 3/4 | undecided (too few firings in the corpus) |

- **Dataset positives judged vulnerable by both agents** (480-item round): IntegerOU 5/49, Timestamp 3/49, TOD 11/39, UnusedReturn 27/47.
- **Definition sensitivities that drive the numbers** (please use the same reading in your branches):
  IntegerOU = exploitable by an untrusted actor (owner-only / owner-set operands are NOT vulnerable; CVE/VeriSmart count them);
  UnusedReturn: a raw transfer of a token that reverts anyway (protocol-own, WETH, USDC…) is the main rater disagreement; under the
  exploitable principle it is SAFE.
- **Other evidence:** VeriSmart-clean n=39 IntegerOU recall INT_011 0.923 (can-wrap notion); fix differential on U1 train pairs:
  RET_V10_ERC20 0.89 vs 0.29 (disjoint), TOD_DEFI_NODEADLINE 4/4 vs 0.07.
- **Next here:** rules v10.1 for the measured FP causes (RET: only user-chosen tokens; ETH helper FP; TOD_DEFI_NODEADLINE), under a
  NEW prereg scored on NEW samples never rated before.
