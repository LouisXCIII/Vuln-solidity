# PREREG mutation v2 — paired mutation positives, second attempt (written 2026-12-15, BEFORE any v2 mutant is generated)

Status: written before generation, rating, training or evaluation; changes only by dated addendum. User decision 2026-12-15 (this
session): "1 có" (run mutation v2). Predecessor: PREREG_mutation_v1.md (+A1–A3): UnusedReturn mutants 36/40 VULN, LCB 0.795 → FAIL;
IntegerOU infeasible (7 mutants, hosts 98% solc ≥ 0.8). Every v1 cause is addressed below; nothing of the v1 kit is reused.

## 1. Changes from v1 (each answers a measured v1 failure)
1. UR3 (safeTransfer→transfer) only when the receiver is an ERC20: its declared or cast type matches /ERC20|IERC20\w*/ and not
   /721|1155|NFT/, with exactly 2 (safeTransfer) or 3 (safeTransferFrom) arguments; receiver type unknown → no UR3.
   (v1: 2 of 4 non-VULN mutants were ERC721.)
2. Host functions ≤ 6000 characters, so items are never truncated (v1: 1 non-VULN item was truncated).
3. No operator may exceed 50% of a class's kept mutants (v1: UR3 = 90%).
4. Second host source for pre-0.8 code: external_benchmarks/smartscan/full (etherscan contracts, ~96% solc < 0.8), code only (its
   labels are not used). Excluded: files containing injected snippets (contract Inject / EthKeeper / TokenCheck, the BCCC leak);
   files or contracts whose normalized hash is in sealed_test_v1 / sealed_test_contest_v1 sealed_hashes.txt (any kind, any role,
   build_sealed_test.norm_hash / contract norm); host functions whose whitespace-free comment-free text equals any trainset row's;
   host functions with token-5-gram Jaccard ≥ 0.7 to any evaluation gold item of the class; duplicate host functions (same
   normalized text) keep one. A smartscan file is its own family; ≤ 2 mutants per file.
   Rule silence for smartscan hosts: the v10 rules (RULES_V10=1, as v10_pc15) are run on the host file; no target-class finding in
   the function span.
5. Trainset hosts as in v1 §2, minus every row of the v1 validity kit.
Operators, compile gate (full / parse), "caller reaches" and guard conditions: as v1 §3–4.1 and A1.

## 2. Validity gate (per class, before any training)
60 mutants (uniform over kept, seed 20261215) + 60 decoys (30 unmutated hosts of other kept mutants, 30 natural non-gold rows of the
class: 15 positives, 15 neg_fix), shuffled, two isolated raters (Opus 5.5, Fable 5.1; KEY-free copies; same DEFINITIONS). Gate:
agreed-VULN share of mutants ≥ 0.90 and one-sided Wilson LCB ≥ 0.80 (e.g. 54/60 → 0.82), AC1 ≥ 0.4, decoy VULN rate < mutant VULN
rate. Fewer than 60 kept mutants → all kept mutants are rated and the same gate applies. A failing class: arm M not trained.

## 3. Training and evaluation (as v1 §5–6 unless stated)
- Primary model (decision-bearing): UniXcoder-base (microsoft/unixcoder-base, local cache) fine-tuned per class: function code,
  comments stripped, max 512 tokens (head 384 + tail 128 when longer), 4 epochs, lr 2e-5, batch 16, AdamW, weighted BCE for class
  balance, seed 20261215, one GPU job at a time. Secondary (reported, not decision-bearing): the v1 TF-IDF + LR.
- Arms: M, N (UnusedReturn), M+N, with v1's negatives (5 × #mutants rule-silent OtherLogic, + IntegerOU neg_fix).
- Evaluation: natural agent gold of v1 §6 (agent_gold_v1_480, v1_714, v2_66, human_gold_v3; agreed only). Comparators RULE-ANY,
  RULE-LABEL (UnusedReturn), DIFF-ONLY. POSITIVE iff the paired-bootstrap 95% lower bound of AP(arm) − max AP(comparators) > 0.
- Declared secondary: arms without training rows from gold families (as v1 A2).

## 4. Not evidence
v1 kit items, generator development counts, agent relabels as labels, cloud-branch numbers.

## Addendum A1 (2026-12-15, after generation, BEFORE any v2 validity answer is scored and before any training)
- Generator mutate_v2.py at 6e8c0e3, `--max-files 4000` (smartscan files with ≥ 1 candidate host function, seed-shuffled; an
  implementation cap fixed before the run), analyzer with 12 processes. Smartscan skips: injected-snippet files 11165, functions
  identical to a trainset row 8790, duplicate functions 23024, no installed solc for the pragma 1447, sealed-set file matches 34,
  near-duplicates of evaluation gold 10. 2887 host files rule-checked, 0 analyzer failures.
- Kept: UnusedReturn 1386 (1133 families; smartscan 1320, trainset 66; UR5 693 = the 50% cap, UR1 415, UR2 115, UR3 149, UR4 14);
  IntegerOU 456 (396 families; smartscan 450, trainset 6; IO1_sub 228 = the cap, IO1_add 127, IO2 90, IO3 6, IO1_mul 5).
  IO2 lost 223 candidates to rule silence (the host already has raw `A - P`), as designed.
- Validity kits (out/validity_<cls>_v2, local): 60 mutants + 30 unmutated hosts + 15 natural positives + 15 natural neg_fix each;
  UnusedReturn mutants UR5 34 / UR1 16 / UR3 5 / UR2 5; IntegerOU IO1_sub 30 / IO1_add 23 / IO2 5 / IO3_- 1 / IO1_mul 1. Longest item
  ~4.3k chars (no truncation). v1 kit rows excluded from natural decoys. Raters: Opus 5.5 and Fable 5.1 per class, KEY-free copies.

## Addendum A2 (2026-12-15) — validity gates (§2), scored before any training
- UnusedReturn: AC1 0.984; mutants agreed VULN 60/60 (UR5 34/34, UR1 16/16, UR3 5/5, UR2 5/5), one-sided Wilson LCB 0.957;
  unmutated hosts 1/30 VULN, natural positives 7/15, natural neg_fix 4/15 (decoys 0.20 < 1.00) → **PASS**; arms M, N, M+N trained.
- IntegerOU: AC1 0.983; mutants agreed VULN 43/60 = 0.717, LCB 0.613 → **FAIL**; hosts 0/30. Arm M not trained (no rescue).
  Per operator: IO1_sub 24/30, IO1_add 14/23, IO2 5/5, IO3_- 0/1, IO1_mul 0/1. Rater reasons on the 16 agreed-SAFE mutants (design
  input for a later prereg only): trusted caller not caught by the generator's auth check (custom modifiers ownerOrMinter, backEnd,
  storageAccessControl, isContractCaller, admin-only; ~9); totalSupply − value bounded through `require(balance >= value)` because
  totalSupply ≥ any balance, i.e. a guard on a different but dominating expression (~6); fee counter bounded by a SafeMath sub of the
  same operand (2). IO2 (drop the guard) was 5/5.

## Addendum A3 (2026-12-15) — UnusedReturn results (scored once; out/eval_v2_UnusedReturn.json, local)
Natural agent gold: 336 agreed items, 179 VULN. Comparators AP: RULE-LABEL (RET_V11) 0.888, RULE-ANY 0.838, DIFF-ONLY 0.837.
Primary (UniXcoder, decision-bearing), AP and AP − max comparator [paired bootstrap 95%]:
- **Arm M (1386 mutants + hosts + 6930 rule-silent negatives): 0.971, +0.083 [+0.051, +0.114] → POSITIVE.**
- Arm N (41 gold-validated natural positives): 0.935, +0.047 [+0.012, +0.080] → POSITIVE.
- Arm M+N: 0.938, +0.053 [−0.007, +0.104] → NEGATIVE (lower than M alone; single seed).
Secondary (not decision-bearing): no-gold-families M 0.973 [+0.054, +0.115], M+N 0.976 [+0.058, +0.118], N 0.920 [−0.002, +0.064]
(arm N's gain shrinks without gold families: partly family overlap; arm M's does not). TF-IDF arms 0.870–0.894, none beat the rule:
the gain comes from the pretrained code model, not from the mutation surface (DIFF-ONLY 0.837).
Caveats: one seed per arm (M vs M+N ordering is within seed noise); gold kits oversample rule firings (prevalence 53%), so AP is not
deployment precision; mutant hosts are 95% smartscan pre-0.8 code, gold is mostly trainset audit code, so the transfer is real but
the operating threshold must be set on gold, not on mutants. IntegerOU: gate failed (A2), no arm.

## Addendum A4 (2026-12-15, BEFORE running) — robustness checks for the UnusedReturn arm M (requested by the formal peer)
1. Seeds: arm M (primary rows, UniXcoder, same recipe) retrained with seeds 1, 2, 3; each scored on the same 336-item gold with the
   same paired bootstrap vs max(RULE-LABEL, RULE-ANY, DIFF-ONLY). Reported: AP per seed, mean, and the worst seed's CI. The A3
   verdict stands only if the worst seed's lower bound is > 0.
2. Realistic-prevalence kit (prevalence_v2.py): corpus = trainset rows not in FE.EXCL (MUST_EXCLUDE/PROTECTED), not in any gold or
   mutation-validity kit, not used in arm M training (hosts, sampled OtherLogic negatives), code ≤ 6000 chars, whose code contains a
   `.transfer(` / `.transferFrom(` / `.send(` / `.call` site. Score = mean sigmoid of the three seed models. Kit: top-60 by score among
   rows where RET_V11_USER_TOKEN does NOT fire + top-60 among rows where it DOES fire (≤ 3 rows per family in each list) + 40 decoys
   uniform from corpus rows where no UnusedReturn rule fires, shuffled, same item format and DEFINITIONS. Rated by the peer's two blind
   raters. Reported: agreed-VULN precision of each top-60 list (Wilson CI), decoy VULN rate, AC1. The model "finds bugs the rule
   misses" iff the non-RET_V11 top-60 agreed-VULN precision has a 95% lower bound above the decoy VULN rate.

## Addendum A5 (2026-12-15, before re-running A4) — protected-set gap found by the formal peer
- The A4 run was stopped before it finished; nothing from it was read.
- sealed_test_v2 sources are absent on disk (src*/ dirs empty since 2026-11-23, lvnhuong-owned), so function-level checks against
  it compared with an empty set; DHL>=2025 was read empty by formal_check_v1. Peer check (formal_check_mutation_v2, 0090dcf):
  mutation v2 hosts vs sealed_hashes_v2 / DHL>=2025 / pairs_v3 val-test-sealed / GATE98 t2 → 0 hits. function_key kind not checked
  (needs a lvnhuong-owned vocab file).
- Fixes now in code: features.excluded_ids() (shared, raises on a missing/empty list) with the DHL TSV
  (trainset_MUST_EXCLUDE_dhl2025_v1.tsv, md5 57fef1ef; 7 rows) — all 7 were already absent from the v10_pc15 feature table (other
  exclusion lists), so no trained or evaluated result changes; sealed_hashes_v2.txt added to the mutation sealed list (fails loudly if
  empty); train_eval_v2 / prevalence_v2 drop mutants byte-identical (whitespace/comment-normalised) to any eval-gold item: 1 of 1386
  (1 mutant == 1 eval-gold item; ids in the local KEY). The A3 numbers are kept as reported; the A4 seeds run on the cleaned set decides.

## Addendum A6 (2026-12-15) — A4 results (run on the A5-cleaned set; 1 gold-identical mutant dropped)
- Arm M, UniXcoder, same 336-item gold, AP and AP − max comparator [paired bootstrap 95%]: seed 1 0.931 +0.044 [−0.016, +0.095];
  seed 2 0.944 +0.056 [+0.007, +0.101]; seed 3 0.976 +0.087 [+0.057, +0.118]; (A3 seed 20261215: 0.971 +0.083 [+0.051, +0.114]).
  Mean of seeds 1-3 0.950. Worst seed's lower bound −0.016 → by A4 the A3 verdict is **NOT ROBUST**: arm M beats RULE-LABEL on
  average in every seed, but not with seed-robust 95% confidence. Reported as "positive in 3 of 4 seeds, not robust".
- Prevalence kit (out/prevalence_UnusedReturn, local): the A4 corpus has only 472 rows after every exclusion (gold, all kits, EXCL,
  arm-M training rows, ≤ 6000 chars, call site), and RET_V11 fires on only 6 of them, so the kit is top-60 non-RET + all 6 RET + 40
  rule-silent decoys = 106 items (score cut 0.983 non-RET). Rated by the peer's two blind raters.

## Addendum A7 (2026-12-15) — realistic-prevalence kit result (A4 §2; items/definitions verified identical to what raters saw)
- 106 items, AC1 0.929, agreement 0.962. Agreed VULN [Wilson 95%]:
  top-60 by arm-M score where RET_V11 does NOT fire: 55/60 = 0.917 [0.819, 0.964]; all 6 RET_V11 firings: 6/6;
  40 rule-silent decoys: 3/40 = 0.075 [0.026, 0.199].
- A4 criterion (non-RET top-60 lower bound 0.819 > decoy rate 0.075) → **MET**: the arm-M ranking surfaces real unchecked-return
  bugs the label-grade rule misses, at ~0.92 precision in its top 60 of this corpus.
- Sensitivity (raters applied the reverting-token clause literally; counting those 6 items SAFE): non-RET top-60 50/60 = 0.833
  [0.720, 0.907]; RET 5/6.
- Where those 60 come from: 55 have another (anchor-tier, not label-grade) UnusedReturn v10 rule firing, 5 have no UnusedReturn rule
  (4 VULN); 49/60 are cgt (pre-0.8 `send`/`call` without a check). So the gain is mostly better precision among anchor-rule
  candidates plus a few rule-silent finds, on old-style code. Combined with A6 (not seed-robust on gold AP), the arm is reported as
  "useful as a ranker over anchor candidates, AP gain not seed-robust", not as a replacement for RET_V11.
