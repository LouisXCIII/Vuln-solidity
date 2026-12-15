# PREREG mutation v1 — paired mutation positives for UnusedReturn and IntegerOU (written 2026-12-15, BEFORE any mutant is generated)

Status: written before generation, validity rating, training or evaluation. Changes only by dated addendum. Proposal B5 of the formal
peer (2026-12-13), accepted as a pilot with conditions. Predecessors: PREREG_label_grade_v1–v4 (unified_v1/).

## 1. Question
The corpus has almost no gold-validated positives outside the gold kits (positives_v2: UnusedReturn 231 of which 190 in gold kits,
IntegerOU 0). Can single-statement mutations of gold-clean functions supply training positives that make a code model beat the rule
tier on NATURAL agent-gold items? If not, the arm is reported negative.

## 2. Hosts (frozen definition)
Trainset rows (pick_by_class/expand_v1/trainset_v1.jsonl.gz) with cls OtherLogic, features ok (v10_pc15), code present, and
- no v10 rule of the target class fires (rule-silent; agent gold: rule-silent OtherLogic is 0/46 VULN for both classes);
- not in any gold kit (agent_gold_v1_480, v1_714, v2_66, human_gold_v1–v4), not in FE.EXCL (MUST_EXCLUDE 143 incl. the PROTECTED
  sealed sets, exclusions_v1_1, evalfamily, tokid);
- the containing file (slices_v1 files.jsonl.gz via units.jsonl.gz) compiles with the highest installed solc that satisfies its pragma.
At most one mutant per host row, at most 2 mutants per family per class (seed 20261215). A mutant keeps its host's family and fold.

## 3. Operators (each mutant differs from its host in exactly one statement)
UnusedReturn (ERC20 transfer/transferFrom, address.send, low-level call):
- UR1 unwrap-require: `require(X.transfer(..)[, msg]);` → `X.transfer(..);` (also transferFrom, send).
- UR2 unwrap-if: `if (!X.transfer(..)) revert(..)/throw;` → `X.transfer(..);`
- UR3 safe-to-raw: `X.safeTransfer(a, b);` / `X.safeTransferFrom(a, b, c);` → `X.transfer(a, b);` / `X.transferFrom(a, b, c);`
- UR4 drop-check: `require(ok[...]);` deleted where `ok` was captured from transfer/transferFrom/send/call in an earlier statement.
- UR5 transfer-to-send: `A.transfer(v);` (ETH, one argument) → `A.send(v);`
Every UnusedReturn host function must also write state (assignment to an indexed/storage target or ±=), so "goes on as if it
succeeded" holds.
IntegerOU (wrap reachable by a caller-chosen operand; the v3 A1 SAFE causes are excluded by construction):
- IO1 strip-safemath (pre-0.8): `A.sub(P)` → `(A - P)`; `.add` / `.mul` likewise, one call per mutant.
- IO2 drop-guard (pre-0.8): delete `require(A >= P)` / `require(P <= A)` (single condition) that guards a later `A - P` / `A -= P`.
- IO3 unchecked-wrap (≥ 0.8): `A -= P;` / `A = A - P;` (also +, *) → `unchecked { <same statement> }`.
For every IntegerOU mutant: P is a parameter of a function any caller reaches (non-view, no onlyOwner/auth modifier, no
msg.sender==/hasRole check), the result is written to state, and after the mutation no remaining require/assert/if in the function
mentions both A and P (and, for add/mul, none mentions P). Operators with fewer than 10 valid mutants are reported, not dropped.

## 4. Validity gates (before any training)
1. Static: host file and mutant file both compile with the same solc (prlimit --as=8000000000, ≤ 4 workers); diff = one statement
   inside the host function's line span. Nothing is executed.
2. Rule-anchor diagnostic: the v10 rules are run on mutants; the share where a target-class rule fires inside the mutated function
   is REPORTED. It is not a filter: filtering on it would make the arm learn the rule tier by construction. (Deviation from the
   peer's "anchor fires on the mutated line" condition, stated here before generation.)
3. Label validity on agent-rated gold: per class a uniform sample of 40 mutants, mixed with 40 decoys (20 unrelated hosts unmutated,
   20 natural non-gold rows of the class), shuffled, rated by two isolated raters (same DEFINITIONS, KEY-free copies). Gate: agreed
   VULN share of mutants ≥ 0.90 point and one-sided Wilson LCB ≥ 0.80; AC1 ≥ 0.4; decoy VULN rate < mutant VULN rate. A class
   that fails: its arm M is not trained; no rescue edit inside this prereg. These 80 items per class are never evaluation items.

## 5. Training arms (one binary model per class; all non-gold rows may be used, gold rows never)
- Model (primary): TF-IDF over code tokens (comments stripped, identifiers kept, operators as tokens) + L2 logistic regression,
  C chosen by family-grouped 3-fold CV inside training data. Secondary, exploratory: UniXcoder fine-tune if the weights are
  readable by this account (not decision-bearing).
- Arm M: positives = mutants; negatives = their hosts (pairs) + rule-silent OtherLogic non-host rows (up to 5× positives) +
  neg_fix rows of the class (IntegerOU only; UnusedReturn neg_fix is 13/36 VULN on gold).
- Arm N (UnusedReturn only): positives = positives_v2 outside gold kits; same negatives without the hosts.
- Arm M+N (UnusedReturn only).
- DIFF-ONLY baseline: a regex scorer for the post-mutation surface (bare statement-level transfer/transferFrom/send/call for
  UnusedReturn; raw `-`/`+`/`*`/`-=`/`+=` on a parameter in pre-0.8 or `unchecked` code reaching state for IntegerOU). If the
  model does not beat it, the arm learned the mutation surface only.

## 6. Evaluation (natural agent gold only, scored once)
Items: every agreed (both VULN or both SAFE) item of the class in agent_gold_v1_480, v1_714, v2_66, human_gold_v3 (rule sample +
decoys); UNSURE/disagreed dropped. Mutant-validity items (§4.3) excluded.
- Comparators: RULE-ANY (any v10 rule of the class fires, v10_pc15), RULE-LABEL (RET_V11_USER_TOKEN, UnusedReturn only),
  DIFF-ONLY.
- Metric: average precision (AP). Decision: arm X is POSITIVE for class c iff AP(X) − max(AP of comparators) has a paired
  bootstrap (2000 resamples of items, seed 20261215) 95% lower bound > 0. Otherwise NEGATIVE, reported as such.
- Also reported: precision at the recall of RULE-ANY, per-kit AP, and the gold-kit composition caveat (kits oversample rule
  firings, so rule recall on gold is optimistic).

## 7. Not evidence
Mutant validity items, development runs of the generator on hosts (counts only), cloud-branch numbers, agent relabels as labels.

## Addendum A1 (2026-12-15, after generation, BEFORE the validity kit is built or rated and before any training)
Generator `mutate_v1.py`; facts of the run (out/REPORT.md, local):
- Host pool: 4292 rule-silent-eligible OtherLogic rows, 98% of them solc ≥ 0.8 (audit_sherlock 1658, pairs_v3 1217, code4rena 1038).
  So IO1/IO2 (pre-0.8) have almost no hosts and IO3 is IntegerOU's only operator with volume.
- Implementation choices, fixed now: single-line statements only, line count kept (UR4/IO2 blank the line); no comment on the mutated
  line; "caller reaches" = public/external, no only*/auth modifier, no msg.sender/hasRole/_check* in the body (internal functions are
  not hosts); for add/mul P may occur at most twice in the body and in no condition or token call (v3 A1 cause 1); for sub only
  §3's condition (no guard relating A and P).
- Compile gate (§4.1): `full` = solc type-check of the file (imports inlined by project_context_v10 when none is missing), else
  `parse` = `--stop-after parsing` (solc ≥ 0.7 only; older files with imports skipped). parse-only does not type-check: of the kept
  mutants, UnusedReturn 36 full / 88 parse, IntegerOU 1 full / 6 parse; mode is recorded per mutant.
- Kept after caps: UnusedReturn 124 (UR3 111, UR4 7, UR1 4, UR5 2; 77 families; 59 dev / 65 hold). IntegerOU 7 (IO3_- 5, IO3_+ 1,
  IO1_sub 1; 6 families).
- IntegerOU: 7 < 40 → §4.3 cannot be run, so by §4.3 its arm M is NOT trained. Recorded result for IntegerOU: B5 is infeasible on
  trainset hosts (corpus is ≥ 0.8; exploitable unchecked arithmetic needs open functions with unguarded parameters, which are rare).
- Operator diversity for UnusedReturn is low (UR3 = 90%); per-operator results are reported, nothing is dropped.

## Addendum A2 (2026-12-15, before the validity gate is scored and before any training or evaluation)
- Evaluator `train_eval_v1.py` frozen at this commit. Eval kits: agent_gold_v1_480, v1_714, v2_66, human_gold_v3; a row with
  conflicting agreed labels across kits is dropped. DIFF-ONLY (UnusedReturn) = number of statement-level bare ERC20
  transfer (≥ 2 args) / transferFrom / send / call lines plus captured-but-unused bool results of those calls.
- Negatives shared by all arms: a fixed seed-20261215 sample of rule-silent OtherLogic non-host non-gold rows, 5 × #mutants.
- Declared secondary analysis (not decision-bearing): every arm retrained without training rows from families that have a gold item
  (near-duplicate leakage check); reported next to the primary.
- Rule-anchor diagnostic (§4.2) result is in out/REPORT.md and quoted in A3.

## Addendum A3 (2026-12-15) — results
- §4.2 rule-anchor diagnostic: a v10 UnusedReturn rule already fires in the span of 79% of UR3 mutants (88/111), UR1 4/4, UR4 4/7,
  UR5 2/2; IntegerOU 6/7. Most mutants land where the rule tier already looks.
- §4.3 validity (UnusedReturn, 80 items, two isolated agent raters Opus 5.5 / Fable 5.1, KEY-free copies): AC1 1.0 (every item
  both answered agreed), mutants agreed VULN 36/40 = 0.90, one-sided Wilson LCB 0.795 < 0.80 → **FAIL** (by 0.005). Decoys:
  unmutated hosts 0/20 VULN, natural positives 5/10, natural neg_fix 5/10 (decoy 0.25 < 0.90). Per §4.3 arms M and M+N are NOT
  trained. Non-VULN mutants (design input for a later prereg only): UR3 applied to ERC721 safeTransferFrom (2; NFT transferFrom has
  no bool), item truncated at 6000 chars before the use (1), modifier-enforced balance invariant (1).
- Evaluator run with `--arms N` (the flag only implements §4.3; nothing else changed). Natural agent gold: 336 agreed items,
  179 VULN. AP: RULE-LABEL 0.888, RULE-ANY 0.838, DIFF-ONLY 0.837, arm N 0.866 (no-gold-families 0.872). Arm N − max comparator:
  −0.018 [−0.090, 0.049] → **NEGATIVE**. RULE-ANY point on gold: recall 0.978, precision 0.845 (kits oversample rule firings).
- IntegerOU: infeasible (A1). Net B5 v1 result: no arm beats the rule tier; the label source stays RET_V11_USER_TOKEN.
