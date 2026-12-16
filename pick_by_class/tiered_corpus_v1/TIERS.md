# tiered_corpus_v1 — 3-tier merge for TRAIN + PRECISION certification

Framework (per the merge rules): keep TRAIN, CALIBRATION and HOLDOUT strictly
separate; every clone/family lives in exactly ONE split; dedup exact/normalized code +
address + function/span + clone-family BEFORE splitting; thresholds chosen on
calibration only, never on holdout. SAFE only when the property is verified or a
fix/patch is confirmed; tool-silent / audit-silent = UNLABELED (never SAFE).
Keep provenance, taxonomy mapping, evidence (URL/commit), compiler/era, license,
adjudication. This corpus is kept SEPARATE from Codex's local slices_v3 release_v2
(5208 rows) — different dataset; report numbers for each without mixing.

## TIER 1 — GOLD (train + the positives/negatives a precision bound can use)
- **CGT** (`GOLD_cgt_manifest.jsonl`, github.com/gsalzer/cgt) — manually property-verified,
  excluding **SBcurated** (protected eval) and **SolidiFI** (synthetic). Family-deduped by
  source fingerprint. Gives verified VULN and verified SAFE per class:

  | class | GOLD+ vuln | GOLD− safe |
  |---|---|---|
  | IntegerOU | 741 | 327 |
  | TOD | 476 | 700 |
  | DoS | 359 | 1324 |
  | UnusedReturn | 311 | 1359 |
  | Reentrancy | 257 | 1516 |
  | Timestamp | 120 | 1 |
  | AccessControl | 80 | 1606 |
  | OtherLogic | 1224 | 1537 |
  | **total** | **3568** | **8370** |

- **GOLD-exploit (strongest sub-tier)** = the 131 exploit-run / human-adjudicated confirmed
  rows already in `consolidated_v1` (DeFiHackLabs, CoinFabrik, Proof-of-Patch, CVE manual):
  AccessControl 36, Reentrancy 35, CallToUnknown 12, IntegerOU 8, DoS 5, TOD 4, UnusedReturn 2, DoSGas 1.
- **Bastet** (arxiv 2606.03387): import ONLY the 849 fully-expert-annotated findings (not the
  4402). PENDING fetch; map taxonomy strictly, keep non-equivalent senses separate.

MANDATORY dedup before use: CGT overlaps the existing corpus and release_v2 (Codex found
311 source=cgt rows already in release_v2) → dedup CGT vs consolidated_v1 AND vs release_v2
by fp_sol/fp_runtime + address + family before any split.

## TIER 2 — SILVER / weak train (low weight, keep label_source/tool/version/confidence)
- **SmartBugs-Wild + smartbugs-results** (12G local, 95,253 Slither result files, 9-tool;
  DASP mapping `metadata/vulnerabilities_mapping.csv`). Tool labels → y_weak, low weight.
  Tool-silent ≠ SAFE. (counts: pending parse of results/slither, see NEXT.)
- **DIVE** (22,330 contracts / 8 classes, nature s41597-026-07025-5): multi-tool VOTE, not
  manual gold → weak, low weight. PENDING fetch.

## TIER 3 — HOLDOUT (never train / never tune threshold here)
- **BlockBench** (124M local, github.com/Block-Bench/base) — 263 real bugs, 13 types, 1343+
  variants, temporal/zero-shot split. Use its own split; threshold NEVER tuned on it.
- **CVE-Smart-Contracts** (491, already in consolidated_v1) — authors do NOT independently
  verify each CVE claim → **candidate holdout AFTER human validation** (see
  holdout_v1/adjudication_cve_v1), never auto-gold.
- **SolidiFI** — robustness/synthetic test ONLY; never mixed into real-world gold.

## Per-class headline (GOLD vuln, merged view)
CGT + exploit/human confirmed give hundreds of verified positives for the main classes
(IntegerOU 741, TOD 476, DoS 359, UnusedReturn 311, Reentrancy 257+35, AccessControl
80+36) and thousands of verified negatives — enough to train and to seed a precision
bound, once family-deduped and split with calibration/holdout kept separate.

## NEXT
- Parse smartbugs results/slither → per-class SILVER counts.
- Fetch Bastet 849 + DIVE; map taxonomy strictly.
- Run the family dedup (CGT ∪ consolidated_v1 ∪ release_v2) and cut train/calibration/holdout.

## RESULT — SILVER counted + family-dedup + split (build_splits.py)

**SILVER (SmartBugs-Wild, Slither weak-positive contracts/class):**
UnusedReturn 12199, Reentrancy 8764, DoS 2555, AccessControl 2356, Timestamp 1988
(17665 contracts; tool-silent ≠ SAFE → positives only). `SILVER_sbwild_manifest.jsonl`.

**Family-dedup + split** (`split_assignment.jsonl`, 42626 rows → **24296 unique families**;
592 cross-source overlaps collapsed; family = normalized address else fingerprint; each
family in exactly ONE split). Split: train 23292 / calibration 555 / holdout 449 families
(+ BlockBench 944 .sol held separately). Tier rank GOLD-exploit>GOLD>SILVER>WEAK.

TRAIN families per class (tier):
| class | GOLD-exploit | GOLD(CGT) | SILVER | WEAK |
|---|---|---|---|---|
| Reentrancy | 31 | 1432 | 8513 | 224 |
| AccessControl | 26 | 1467 | 2191 | 507 |
| DoS | 4 | 1407 | 2439 | 348 |
| UnusedReturn | 2 | 1465 | 11912 | 31 |
| TOD | 2 | 972 | 0 | 313 |
| IntegerOU | 1 | 886 | 0 | 291 |
| Timestamp | 0 | 138 | 1926 | 153 |
| CallToUnknown | 9 | 0 | 0 | 0 |
| OtherLogic | 3 | 2469 | 0 | 1242 |

CALIBRATION (GOLD only, family-disjoint, for threshold selection): Reentrancy 269,
AccessControl 268, UnusedReturn 272, DoS 261, TOD 194, IntegerOU 175, Timestamp 28.

HOLDOUT (CVE candidate families + BlockBench): thin for the key classes (Reentrancy ~27,
AccessControl ~32) → the 149/class precision holdout is still completed by adjudicating
detector ALERTS on a population (holdout_v1), NOT by these pre-labelled families alone.

Still owed to the formal machine: protected-set family dedup (pairs_v3/sealed_test_v2/
SCRUBD/Salzano/SmartBugs-curated/handlabel/independent_test/DHL≥2025/GATE98); dedup vs
Codex release_v2 (311 cgt rows); materialize source locally (no source committed here).

## Research update — additional sources (PENDING fetch) + rule discipline

Classified per tier; holdouts NEVER enter train and NEVER tune thresholds.

### GOLD / eval-grade positives (map source + adjudicate location before gold-nhãn-hàm)
- **EVMbench** (OpenAI/Paradigm/OtterSec): 120 high-sev from 40 audit repos; detect/patch/
  exploit with oracle tests on subsets. Audit-grade positives/eval; DETECT judged vs
  report/model-judge → adjudicate finding+location before using as function gold.
- **ACToolBench** (ASE'25): 180 AC vulns, 165 contracts/180 funcs (CVE+DeFiHackLabs+Code4rena,
  2 independent reviewers). AccessControl priority. 18 closed-source → NOT training source;
  positive-only → cannot measure precision without negatives.
- **Reentrancy-in-age-of-LLMs** (2026): 432 manually-verified real contracts (Reentrancy
  gold candidate) + 143 handcrafted scenarios → keep scenarios as STRESS-TEST only, not in
  production distribution.
- **ScBENCH** (MSR'26): 653 manually-labelled (reentrancy, suicidal/selfdestruct, integer
  overflow) → gold EVAL candidate AFTER overlap+license audit (already flagged as likely
  SmartBugs-curated overlap).

### SILVER (until human review)
- **C4Audit / GiAnt** (7711 findings / 388 contests): extraction uses an LLM judge → SILVER.
- **solidity-audit-findings** (23625 raw): dataset card says ~78% of the PoC field is
  PLACEHOLDER → do NOT count those as exploit labels; filter before any use.

### HOLDOUT (external positive evidence; never train / never tune threshold here)
- **SCONE-Bench** (Apache-2.0): 417 incident tasks, historical EVM fork, FlawVerifier must
  extract ≥0.1 native token (strong exploit evidence); 12 post-cutoff (Jan 2026+) kept
  separate. Contract/EVM tasks, NOT 417 function labels and NO negatives → external
  holdout/positive evidence after source mapping.
- **EVMbench exploit/patch oracle subset** may also serve as holdout.
- BlockBench (already TIER 3).

### Rule / signature discipline (MANDATORY)
A rule match is a CANDIDATE, never a confirmed TP. For every firing record: rule/detector
ID + exact path evidence + target sink + confidence tier. Scanner labels are NOT gold.
Slither confidences to validate on gold per class: suicidal High/High; arbitrary-send
High/Med; reentrancy-eth High/Med; unchecked-lowlevel Med/Med.
Per-class TP proof requirement (else leave UNLABELED, never SAFE from silence):
- AccessControl: reachable path public caller → privileged sink, guard missing/bypassed
  (static-only tools ~3–8% recall on hard AC → never infer SAFE from silence).
- Reentrancy: external call before state update on a reachable callback/reentry that
  corrupts state/value (PoC/fork or independently-verified audit).
- UncheckedCall/UnusedReturn: ignored return on an op whose failure misstates state/funds
  (a low-level call existing is not a TP).
- IntegerOU: only Solidity <0.8 or unchecked; confirm reachable boundary + SMT/Foundry
  fuzz (no +/- regex positives).
- Timestamp/TOD: must show effect on payout/settlement/price/ordering with feasible gain.
- DoS: attacker-controlled input that locks users/withdraw/settlement (not just a loop).

### RULE_TP_MATRIX (owed)
Add `RULE_TP_MATRIX.md` (detector→class: TP/FP/FN/unanalyzable, per-source, per-era, exact
counts) measured on GOLD per class. Benchmarks show spiky per-class recall and large F1
transfer gaps between datasets (one 2026 benchmark: Slither reentrancy FPR 17.8%). Report
precision–coverage with CP bounds, not scanner accuracy.

### Precision reality
98–99% TP precision needs AUDITED NEGATIVE CONTROLS / fixed versions. SCONE/EVMbench/bug
corpora are mostly positive → insufficient alone for precision. Keep family/clone splits
independent; never tune thresholds on BlockBench/SCONE/EVMbench.

## FETCHED (this pass) — mapped into tiers

| source | tier | fetched | mapped |
|---|---|---|---|
| **ACToolBench** (MIT) | GOLD AccessControl | 94 AC vulns, function-level + source | `GOLD_actoolbench_AC_manifest.jsonl`; 76 have local source (trainable), 18 closed-source EXCLUDED from train; positive-only (no precision alone) |
| **SCONE-Bench** (Apache-2.0) | HOLDOUT | 429 exploit tasks (417 + 12 post-cutoff) | `HOLDOUT_scone_manifest.jsonl`; EVM-fork tasks, NOT function labels, source not in repo → map before use; NEVER train / NEVER tune threshold |
| solidity-audit-findings (23625) | SILVER | git-LFS pointer only (111MB on blocked LFS CDN) | PENDING (LFS unreachable here) |
| EVMbench | GOLD/eval | cdn.openai.com blocked | PENDING |
| ScBENCH (653) / Reentrancy-2026 (432) | GOLD-eval / Reentrancy | arXiv PDF, no reachable dataset repo | PENDING (fetch on local) |

**AccessControl gold after ACToolBench:** CGT 80 + exploit/human 36 + ACToolBench 76 (trainable)
≈ **192 verified-positive AC families** (+ CGT 1606 verified-SAF negatives) — the bottleneck
class is now well-covered. ACToolBench is positive-only, so precision still needs the verified
negatives (CGT SAFE) + the blind holdout.

Dedup note: ACToolBench DeFiHackLabsCVEs overlaps consolidated_v1 DeFiHackLabs + CVE by
address → run the address/family dedup (build_splits.py) when folding in. SCONE task ids
(bancor, …) likewise overlap DeFiHackLabs incidents — keep them HOLDOUT-only and remove any
overlapping family from train.
