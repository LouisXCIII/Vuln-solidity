# RESULTS: Salzano 2025 and DAppSCAN, and what the label model actually does (2026-12-08)

Two measurements finished today on top of `RESULTS_anchor_sbcurated_2026-12-08.md`, both with `RULES_V10=1` and
`--map-variant spec` (the corrected `BadRandomness` map plus `DoS ∪ DoSGas` pooling). Both are read-only check sets.

| benchmark | contracts | annotated functions | negative pool (functions) | era |
|---|---:|---:|---:|---|
| SmartBugs-curated | 143 | 168 | ~1 000 | all 0.4.x |
| Salzano 2025 | 2 182 (2 061 analysed) | 2 614 | 42 632 | 0.4.x–0.5.x |
| **DAppSCAN-SOURCE** | **948** | **745** | **21 137** | 157×0.4, 163×0.5, 250×0.6, 88×0.7, **271×0.8** |

## 1. The headline: anchor recall collapses on auditor-grade real-world code

| class | SBcurated L1 | Salzano L1 (npos) | **DAppSCAN L1 (npos)** | DAppSCAN L2 |
|---|---:|---:|---:|---:|
| IntegerOU | 1.000 | 0.968 (1110) | **0.658** (155) | 0.787 |
| Timestamp | 0.882 | 0.963 (721) | **0.812** (69) | 0.899 |
| UnusedReturn | 1.000 | 0.949 (355) | **0.583** (103) | 0.825 |
| DoSGas | — | — | **0.625** (112) | 0.830 |
| DoS | 1.000 | 0.942 (242) | **0.500** (24) | 0.792 |
| Reentrancy | 0.968 | 0.791 (86) | **0.349** (129) | 0.713 |
| TOD | 0.800 | 0.357 (14) | **0.315** (89) | 0.629 |
| AccessControl | 0.762 | 0.500 (86) | **0.075** (53) | 0.604 |
| CallToUnknown | — | — | 0.545 (11) | 0.545 |
| **ALL** | **0.946** | **0.937** (2614) | **0.514** (745) | **0.761** |

**This is not a compiler-era effect.** Splitting DAppSCAN's own files by pragma:

| era | npos | L1 | L2 |
|---|---:|---:|---:|
| `lt08` | 119 | 0.462 | 0.672 |
| `ge08` | 626 | 0.524 | 0.778 |

The 0.4.x files *inside DAppSCAN* score 0.462 — as badly as the 0.8 ones, and far below the 0.968 the same rules get on
Salzano's 0.4.x files. So what changed is not the language version but **what is being annotated**: SmartBugs-curated and
Salzano are small single-purpose contracts carrying textbook instances, while DAppSCAN is auditors' findings on real DApps
(608 audit reports, 682 DApps, average 7 885 LoC and 58 files per DApp, inheritance- and library-heavy). This is the
generalisation gap Chakraborty (TSE'21) and Risse & Böhme (USENIX Sec'24) describe, measured on our own analyzer.

`L2 = 0.761` against `L1 = 0.514` says the region is usually found and the **class** is wrong — a 0.25 gap, against
0.03 on Salzano. For the architecture that is the better news of the two: the slicer still reaches the code, and class
assignment is the model's job. It does mean the published L1 figure must name its benchmark, because 0.95 and 0.51 are
both true.

**AccessControl L1 = 0.075 (4 of 53)** is the worst number in the project. Only three rules score any TP at all here:
`ACC_013` 2, `ACC_V10_FROM` 1, `ACC_V10_SETTER` 1. On Salzano the same class is 0.500 (86 positives). Whatever the
AccessControl rules describe, it is not what auditors report as SWC-105/106/112/115/124.

## 2. Two recommendations from the earlier research files are now WRONG

**(a) `RET_001` must not be deleted.** `RESEARCH_tools_part2_2026-12-08.md §6` item 7 listed it among ten rules to drop
for firing with 0 TP (5 FP on SmartBugs-curated; 1 TP / 486 FP on Salzano). On DAppSCAN it is the **main UnusedReturn
signal**:

| rule | SBcurated | Salzano | DAppSCAN |
|---|---|---|---|
| `EXC_007` | TP 51, recall 0.761, prec 0.797 | TP 319, recall **0.899**, prec 0.780 | TP 1, recall **0.010**, prec 0.071 |
| `RET_001` | TP 0, FP 5 | TP 1, FP 486 | TP **49**, recall **0.476**, prec 0.121, lift 28.1 |

A complete role reversal. The reason is mechanical: `EXC_007` matches only `.send` / `.call` / `.delegatecall` /
`.callcode` (its own docstring), while SWC-104 in modern code is overwhelmingly an **ignored ERC-20 `transfer` /
`approve` boolean**, which is an ordinary function call. The two rules cover two disjoint populations, and each
benchmark contains only one of them.

**(b) The `TOD_DEFI_*` family is not dead either.** `TOD_DEFI_SPOT`, `TOD_DEFI_ZERO`, `TOD_DEFI_NOBOUND`,
`TOD_DEFI_NODEADLINE`, `TOD_DEFI_CALLEE`, `TOD_DEFI_4626` scored 0 TP on both older benchmarks. On DAppSCAN they
produce 7, 6, 3, 2, 2 and 1 TP — together more than half of TOD's 28 TP. They were written for modern DeFi and the
older benchmarks contain none.

**The general lesson: "0 TP" is a statement about the benchmark, not about the rule.** Any delete decision needs at
least one benchmark that contains the population the rule was written for.

## 3. Per-rule, the strongest results across the three benchmarks

Only rules that cleared `prec_lcb95 ≥ 0.5` anywhere:

| rule | benchmark | TP | FP | recall | fpr | lift | prec | prec_lcb95 |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `TIME_012` | Salzano | 262 | 21 | 0.363 | 0.0005 | 725 | 0.926 | **0.895** |
| `REEN_V10_R1@call.user` | Salzano | 29 | 2 | 0.337 | 0.0000 | 7 174 | 0.935 | **0.811** |
| `EXC_007` | Salzano | 319 | 90 | 0.899 | 0.0021 | 422 | 0.780 | **0.744** |
| `EXC_006` | Salzano | 17 | 6 | 0.048 | 0.0001 | 337 | 0.739 | 0.549 |
| `INT_008` | Salzano | 300 | 227 | 0.270 | 0.0055 | 49 | 0.569 | 0.533 |
| `ACC_015` | Salzano | 19 | 12 | 0.221 | 0.0003 | 783 | 0.613 | 0.450 |

`EXC_007` on Salzano is the first rule in the project measured on more than 299 observations (n = 409, 319 clean). Its
LCB95 is 0.744 — so the limit now is **precision, not sample size**, and the five `EXC_007` vetoes in
`RESEARCH_tools_part2 §3b` are the direct path to raising it. Note the same rule's LCB is 0.004 on DAppSCAN, so any
published claim must state the population.

Worst offenders, consistent across benchmarks (candidates for demotion to features, not deletion):
`TOD_T1` (Salzano 1 TP / 1 109 FP), `SEM_INT` (DAppSCAN 65 TP / 1 555 FP, prec 0.040), `CTU_002` (DAppSCAN 5 TP /
811 FP, prec 0.006), `GAS_002` (DAppSCAN 38 TP / 495 FP for DoSGas, prec 0.071), `DOS_V10_PUSH_OTHER` (DAppSCAN 2 TP /
369 FP), `DOS_V10_PUSH_ADMIN` (0 TP / 232 FP on DAppSCAN, 0 TP / 34 FP on SBcurated — this one *is* safe to drop; three
benchmarks, no TP).

## 4. The label model: the unsupervised arm does not work on this data

`label_model.py` on the Salzano LF matrix, fit on `smartbugs_results` (37 438 functions), held out on
`zeus_vulnerable` (3 105 functions, deliberately uninspected). Four arms: BEST = the single highest-log-LR rule,
OR = any rule fires (what `label_unified_v9` does now), WVOTE = Bayes posterior with **supervised** per-rule rates,
DS = the same posterior with Dawid-Skene **unsupervised** rates.

| class | hold npos | arm | prec | rec | F1 | MCC |
|---|---:|---|---:|---:|---:|---:|
| UnusedReturn | 247 | BEST = OR = WVOTE | 0.810 | 0.964 | **0.880** | 0.872 |
| | | DS | — | 0.000 | — | — |
| Timestamp | 51 | BEST | **1.000** | 0.098 | 0.179 | 0.311 |
| | | OR | 0.308 | 0.961 | **0.467** | 0.533 |
| | | **WVOTE** | **0.867** | 0.255 | 0.394 | 0.466 |
| | | DS | 0.184 | 0.275 | 0.220 | 0.209 |
| IntegerOU | 135 | BEST | 0.343 | 0.089 | 0.141 | 0.157 |
| | | OR | 0.266 | 0.963 | **0.417** | **0.471** |
| | | WVOTE | 0.333 | 0.244 | 0.282 | 0.258 |
| | | DS | 0.327 | 0.244 | 0.280 | 0.255 |

AccessControl (7), DoS (4), Reentrancy (9) and TOD (9) positives on the hold split are too few to read.

Three conclusions, stated as measured and not as hoped:

1. **Dawid-Skene unsupervised estimation fails here.** It collapses to prevalence ≈ 0 for five of seven classes, and
   `mean |log ratio|` against the supervised rates is 0.93–2.49 on sensitivity, against 0.05 on the synthetic
   validation. The cause is visible in the LF matrix: real prevalence is 0.001–0.04 and the rules are strongly
   correlated — many fire on the *same line* — which violates the conditional-independence assumption Dawid-Skene
   rests on. **Step 5 of the plan, as written ("introduce new rules via a label model rather than OR-voting"), must
   use the supervised rates, which `ext_measure.py` already produces, not unsupervised EM.**
2. **Supervised weighting does what it was supposed to**, where there are enough rules: Timestamp precision
   0.308 → 0.867. But the fixed 0.5 posterior threshold is arbitrary and costs most of the recall (0.961 → 0.255).
   The posterior should be used as a *ranking* and the operating point chosen on the fit split for a target
   precision — a threshold sweep, not a constant.
3. **For UnusedReturn no aggregation helps at all**: BEST, OR and WVOTE are numerically identical (`EXC_007` dominates
   and the other two rules add nothing on this population). Where that holds, the labeller should emit the single rule
   and say so.

This is weaker than the external evidence suggested — FSE'24 measured plain majority voting lifting precision
3.35 % → 36.10 % on 10 394 function-level vulnerabilities. The difference is that their vote is across *independent
tools*; ours is across rules inside one engine that share their triggers.

## 5. A real bug found and fixed: `signal.alarm` cannot bound this analyzer

The Salzano run reached 2 160 of 2 182 files and then stopped making progress for nine minutes with two workers
burning 24 minutes of CPU each. `job()` guards itself with `signal.alarm(120)` / `(150)`, but a Python signal handler
only runs between bytecodes, so **an alarm cannot interrupt a single long-running `re` call** — and this analyzer is
built out of large regexes. The alarm never fired, `maxtasksperchild=20` never recycled the wedged workers, and
`imap_unordered` waits for every task, so the run could not terminate.

Fixed in `ext_measure.py` by enforcing the deadline from the parent, where nothing can block it: `run_pool()` gives
each batch its own pool, and whatever has not returned by `--hard-timeout` is recorded as a `hard_timeout` failure
before the pool is terminated and replaced. A wedged file now costs one batch deadline and shows up in the failures
table instead of hanging the run. The DAppSCAN run completed 948 files in about 6 minutes with no timeouts.

The Salzano numbers above are scored from the 2 061 files that had been cached when the run was stopped (94.5 % of
2 182); the missing files are not silently dropped — they simply have no record, and `npos` is computed only over
annotated functions that were located.

## 6. Adapter notes (`--bench-kind dappscan`)

- Ground truth is `DAppSCAN-source/SWCsource/**/<Contract>.json`:
  `{"filePath": ..., "SWCs": [{"category": "SWC-107-Reentrancy", "function": "withdraw", "lineNumber": "L120 - L135"}]}`.
  All 948 `filePath` values resolve; no SWC category is left unmapped.
- `lineNumber` is annotator free text. The parser handles every format present in the corpus, counted not guessed:
  `L12` (895), `L12 - L30` (299), `L12-30` (213), `L12-L30` (148), bare `12` (10), comma / `、` lists, multi-range, and
  `all contract`. A short second number is read as a suffix (`L120-35` = L120–L135, not L35–L120).
- A range longer than `--dappscan-max-range` (default 50) is **dropped, not expanded**: the paper says a lineNumber
  "may include… even the whole Solidity file", and expanding one would mark every function in the file as annotated and
  inflate L1. 53 of 1 646 annotations were dropped this way, 12 are file-level, 33 have no location at all.
- `partition` = the audit directory (`<firm>-<project>`), 606 of them. That is the right grouping unit: files inside
  one audited DApp are near-duplicates of each other, so a dev/hold split must cut between audits (`HANDOFF.md §2`).
- The `function` field (named in 1 235 of 1 646 annotations) is used as a fallback when the annotated line falls
  outside every function span — it points at a declaration or was given approximately. 604 of the 6 268 lines those annotations
  expand to (9.6%) fall outside all spans and are counted, not hidden.
  **Correction (2026-12-08).** An earlier version of this line read "604 of 1 646 annotated lines", which
  conflated annotations with lines: a line-range annotation expands to many lines. Of the 604, **520 are in
  the 83 files that produce no AST at all**, so there are no spans for them to fall inside, and only **84 are
  in a parsed file** - 88% of those being a `}` or a blank line, i.e. an annotation pointing at a closing
  brace. 90% of mapped annotated lines do land inside a function span, so out-of-span placement is a small
  effect, not the large coverage hole the original wording implied.
- 83 of 948 files yield no AST (81 `no_ast`); their annotations contribute no `npos`, so they reduce coverage rather
  than depress L1. 673 files were analysed from a parse-only AST, which still yields function spans.

## 7. What to do next, revised by these numbers

1. **AccessControl is now unambiguously the priority** — L1 0.075 on DAppSCAN, 0.500 on Salzano, and 53 + 86
   positives to work with. DAppSCAN's SWC-105/106/112/115/124 cases have not been inspected and are the right data
   for it, unlike the five SmartBugs-curated misses which are burned.
2. **Un-delete `RET_001` and the `TOD_DEFI_*` family**; drop only `DOS_V10_PUSH_ADMIN`, which has no TP on any of
   the three benchmarks. Re-check the rest of the ten-rule delete list against DAppSCAN before touching it.
3. **Switch the label model to supervised rates with a threshold sweep**, and stop reporting the DS arm as a
   candidate mechanism until the correlation between same-line rules is handled.
4. **Apply the five `EXC_007` vetoes** (`RESEARCH_tools_part2 §3b`): `EXC_007` is the one rule with the sample size
   for a real precision claim (n = 409 on Salzano), and precision 0.780 is what blocks it.
5. **Every published anchor-recall number must name its benchmark.** 0.946 (SmartBugs-curated), 0.937 (Salzano) and
   0.514 (DAppSCAN) are all correct for the same rule set. The third is the one that describes real audited code.
