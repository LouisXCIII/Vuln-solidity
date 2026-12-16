# PREREG agent labels v1 — training labels from blind agent raters at scale (written 2026-12-15, BEFORE any pool item is rated)

Status: frozen before the pool is sampled and before any rating; changes only by dated addendum. Decision: the user, in this session
(2026-12-15, verbatim "2 có cho agent gán nhãn") and in the formal peer's session, allows agent raters to produce TRAINING labels at
scale. Every label produced here has provenance AGENT_LABEL and every result that uses one says so. This supersedes the earlier
"no LLM labels" rule for training labels only; evaluation stays on the existing agreed agent gold.
Also recorded (user, same message, "1 có"): the sealed_test_v2 sources were removed on purpose (sealing); function-level checks
against it need a seal-side check by the owner.

## 1. Classes and waves
Wave 1: IntegerOU, TOD, Timestamp, UnusedReturn (QC items exist in agent_gold_v1_480 dev). Wave 2 (Reentrancy, AccessControl, DoS)
needs its own QC source and is added by addendum before it is built.

## 2. Pool per class (target ~1000 items)
A. Trainset rows (expand_v1 trainset_v1) outside features.excluded_ids() (PROTECTED/MUST/DHL/exclusions), outside every gold and
   mutation/prevalence kit, code ≤ 6000 chars, features ok, and whose FAMILY has no row in any evaluation kit (train/eval
   family-disjoint): (a) rows labelled with the class (positives and neg_fix), (b) other rows where a v10 rule of the class fires,
   (c) rule-silent OtherLogic, uniform, 20% of (a)+(b)+(c).
B. Fill to the target from external_benchmarks/smartscan (etherscan code; mutation v2/v3 exclusions: injected-snippet files,
   sealed_test_v1/contest_v1/v2 hash matches, functions identical to a trainset row, near-duplicates (token 5-gram Jaccard ≥ 0.7) of
   any evaluation gold item, duplicates; ≤ 6000 chars). (a) functions where a v10 rule of the class fires in the span (RULES_V10=1),
   (b) functions with a class site (UnusedReturn: transfer/transferFrom/send/call; IntegerOU: arithmetic on a parameter;
   Timestamp: now/block.timestamp; TOD: swap/deposit/mint/redeem/approve/bid/claim/price) and no class rule, 20% of B. A smartscan
   file is its own family; ≤ 3 functions per file per class.
Item = (function, class). The same function may appear under several classes, never twice under one class.

## 3. Batches and raters
Batches of 150 = 135 pool items + 15 QC items; per class, pool order seed-shuffled (20261215); per rater, item order shuffled
(md5 of seed + item). Item format exactly as the gold kits (function code with hint comments blanked, class name, file pragma);
DEFINITIONS.md of the gold kits (asserted to contain the class section). Folders hold no KEY; the KEY (item, row_id, class,
stratum, family, split, batch) is local and gitignored. Two isolated raters per batch (Opus 5.5, Fable 5.1), run by the formal peer.

## 4. QC
QC items = agreed items of the class from agent_gold_v1_480, dev split only, cycled across batches. Per batch QC agreement = share
of QC items on which a rater's VULN/SAFE equals the gold label (UNSURE counts as wrong). A batch with either rater's QC agreement
< 0.85 is re-rated once by fresh raters. QC items are excluded from every evaluation reported with AGENT_LABEL training.

## 5. Acceptance
Label = both raters agree (VULN or SAFE). Disagreement or any UNSURE → a third rater (Sonnet 5.5) once; majority of the three
VULN/SAFE answers wins; otherwise unlabelled. Report per class: n, agreed, third-rater resolved, unlabelled, AC1, VULN rate by
stratum, per-batch QC agreement.

## 6. Use (a later addendum freezes the training recipe before any model is trained)
UniXcoder per class on AGENT_LABEL positives vs AGENT_LABEL negatives, family-disjoint evaluation on the agreed natural agent gold
(480 hold + 714 + v2_66 + v3 + v4; QC items removed), comparators as mutation v3 (RULE-ANY, RULE-BEST, DIFF-ONLY / RULE-LABEL),
paired bootstrap, ≥ 3 seeds, worst-seed decision. PROTECTED sets only at the end, once, under a separate prereg.

## Addendum A1 (2026-12-15, after the pool was built, BEFORE any rating)
- build_pool.py at a9409f1, --target 1000 --max-files 8000 (smartscan), 12 analyzer processes; 723 evaluation families excluded.
  Smartscan skips: duplicate/trainset-identical functions 36605, injected-snippet files 2096, near-gold 456, sealed 8.
- Pools (the B rule-hit supply ran out for three classes, and B rule-silent stays capped at 20% of B, so they are below target):
  IntegerOU 1000 (A: class pos 68, rule hit 70, silent 34; B: rule hit 662 of 1156, site-silent 166) — 8 batches;
  TOD 648 (A: pos 76, hit 29, silent 26; B: hit 343 = all, silent 174) — 5 batches;
  Timestamp 503 (A: pos 91, neg_fix 107, hit 36, silent 58; B: hit 69 = all, silent 142) — 4 batches;
  UnusedReturn 551 (A: pos 1, hit 33, silent 8; B: hit 317 = all, silent 192) — 5 batches.
  QC pools (480 dev agreed, ≤ 6000 chars): IntegerOU 55, TOD 47, Timestamp 59, UnusedReturn 54 items, cycled 15 per batch.
- 22 batches = 2702 pool items + 330 QC slots; 44 rater calls for two raters. Folders out/batches/<cls>_<nn>/ (no KEY);
  KEY out/KEY_agent_labels_v1.tsv; codes out/pool_items.jsonl.gz.

## Addendum A2 (2026-12-15, BEFORE any batch is scored; raised by the formal peer from rater notes)
Mechanism tags (regex on the item's comment-stripped code, fixed in score_batches.py at this commit; first match wins):
- TOD: approve_race (function name /approve|allowance/i or a write `allowed[..][..] =` / `_approve(`), slippage_deadline
  (/swap|amountOutMin|minOut|minAmount|deadline|slippage|getReserves|getAmountOut/i), displacement (/claim|bid|answer|winner|reveal|
  commit|register|first/i), price_change (/setPrice|price\s*=|rate\s*=|buyPrice|sellPrice/i), other.
- UnusedReturn: erc20_raw (bare statement-level `.transfer(a, b)` / `.transferFrom(a, b, c)`), eth_send_call_last (bare `.send(` /
  `.call` as the last statement of the function), eth_send_call_mid (bare `.send(` / `.call` with statements after it), other.
Reporting: VULN counts per mechanism per class. Labels keep the tag. TOD items tagged approve_race form a separate sub-label
TOD_APPROVE that is NOT used as TOD training data unless the user decides it counts as TOD. The UnusedReturn tags are reported
(both raters apply the reverting-token and send-as-last clauses literally); whether erc20_raw on a protocol-own token or
eth_send_call_last count is decided by the user before training, not after seeing model results.

## Addendum A3 (2026-12-15, before any IntegerOU label is used; raised by the formal peer)
Rater-instance drift: the two Opus rater-1 instances (batches 01–04 vs 05–08) applied the IntegerOU definition oppositely to the
pre-0.8 recipient-side add (`balances[to] += v` with only a sender-balance check): SAFE ("bounded by totalSupply") vs VULN ("no
SafeMath on that operation"); batch 05 has 39 VULN vs 7–12 in 01–04. QC items may not cover the pattern, so QC alone cannot catch it.
- New IntegerOU tags (score_batches.py, first match wins): recipient_add (solc < 0.8; function transfer/transferFrom/_transfer; a write
  `X[to|_to|recipient|dst] +=` or `= X[..] +`; a sender-balance require/if), profit_per_share (profitPerShare_/payoutsTo_/
  tokenPriceIncremental_, Hourglass/P3D), other.
- Items tagged recipient_add or profit_per_share get sub-labels IntegerOU_RECIPIENT_ADD / IntegerOU_PPS and are NOT used as IntegerOU
  training data until the user decides the definition (peer recommendation: SAFE — bounded by totalSupply, not exploitable by an
  untrusted actor).
- Drift check for every class: VULN rate per mechanism tag × batch × rater is reported; a tag whose per-batch rate differs by > 0.3
  between batches of the same rater model is flagged as a definition question for the user.

## Addendum A4 (2026-12-15) — QC outcomes so far (before any label is used for training)
- TOD_04: rater-2 QC 0.80 twice (original Fable, then a fresh Fable re-rate). Both misses are the same contested QC items: pk-level
  QC item with slippage logic in code not shown (both raters UNSURE in TOD_01 and TOD_04) and an ERC4626 deposit without a min-shares
  bound (gold SAFE, raters VULN). §4 allows one re-rate, so TOD_04 contributes NO labels. The QC items are not edited (no rescue).
- IntegerOU_05: rater-1 QC 0.80 (the drifting rater-1 instance of batches 05–08; all three misses are pre-0.8 `+=` on a balance
  rated VULN where the 480 gold says SAFE) → RERATE with a fresh rater 1.

## Addendum A5 (2026-12-15, before any third-rater label is used; raised by the formal peer)
- The third rater (Sonnet 5.5) was never QC'd. Before its votes count: Sonnet rates the full QC pool of each class (480-dev agreed
  items, KEY-free kits ratekits/sonnet_qc_<cls>/). Sonnet QC agreement ≥ 0.85 for a class → its tie-break votes count for that class;
  otherwise every tie-break item of that class stays unlabelled.
- Labels decided by the third rater keep how=third_rater (provenance AGENT_LABEL, tiebreak=Sonnet) and are counted separately;
  every training run is reported with and without them (ablation), never mixed silently.
- Tie-break outcomes are reported per mechanism tag (IntegerOU recipient_add / profit_per_share / other, TOD tags, UnusedReturn tags).

## Addendum A6 (2026-12-15) — Sonnet QC result and the training recipe, frozen BEFORE any AGENT_LABEL model is trained
- Sonnet QC (A5 gate ≥ 0.85): IntegerOU 54/55 (0.982), TOD 46/47 (0.979), Timestamp 59/59 (1.0), UnusedReturn 51/54 (0.944) → all
  pass; third-rater labels count. Wave-1 labels (VULN/SAFE; agreed + third rater): UnusedReturn 329/219 (third 7/2); Timestamp
  61/441 (2/5); TOD 48/185 (9/11); IntegerOU 64/749 (30/8). Held sub-labels: TOD_APPROVE 254/18, IntegerOU_RECIPIENT_ADD 21/122,
  IntegerOU_PPS 1/28. 727 of 778 VULN labels are smartscan code (distribution shift vs the trainset-code evaluation gold).
- Model: train_agent_v1.py, UniXcoder recipe of mutation v2 §3 (train_eval_v2.unixcoder), one binary model per class.
- Training rows: AGENT_LABEL items of the class's own sub-label (VULN = 1, SAFE = 0), minus any row whose family has a row in an
  evaluation kit (480, 714, v2_66, human_gold_v3, v4, v5) and minus QC items.
- Arms: PRIMARY = agreed + third-rater (seeds 20261215, 1, 2, 3); ABLATION = agreed only (seed 20261215). Definition variants
  (seed 20261215; reported, decision-bearing only if the user's definition decision selects them): UR-strict (drop erc20_raw and
  eth_send_call_last items), TOD+approve (TOD_APPROVE labels counted as TOD), IntegerOU+recipient (IntegerOU_RECIPIENT_ADD counted).
- Evaluation: agreed natural agent gold of the class from 480 HOLD only (480 dev = QC), 714, v2_66, human_gold_v3, v4, v5.
  Comparators: RULE-ANY, RULE-BEST (best single v10 rule by AP on this gold), RULE-LABEL (RET_V11, UnusedReturn). POSITIVE iff the
  worst primary seed's paired-bootstrap 95% lower bound of AP(model) − max AP(comparators) > 0.

## Addendum A7 (2026-12-15, BEFORE any AGENT_LABEL result is read; the first run was stopped after a few minutes, nothing read)
Era-shortcut check (727/778 VULN labels are smartscan, mostly pre-0.8; eval gold is trainset code): for every arm and comparator,
report AP inside the pragma strata (< 0.8 / ≥ 0.8), overall AUC, the era-only scorer (pragma < 0.8 indicator) AUC/AP, and eval VULN
counts per stratum. If the model's gain over RULE-BEST disappears inside the ≥ 0.8 stratum, the report says so (era shortcut, as
with C-view). Per-item scores are saved locally (out/scores_<cls>.json.gz). The decision rule of A6 is unchanged.

## Addendum A8 (2026-12-15) — first AGENT_LABEL results (train_agent_v1.py 4905b9c; out/train_<cls>.json, local)
| class | eval gold (pos) | best comparator AP | primary AP by seed (mean) | worst-seed diff [95%] | verdict | AP inside ≥ 0.8 stratum: model / RULE-BEST |
|---|---|---|---|---|---|---|
| UnusedReturn | 296 (172) | RET_V11 0.910 | .937 .953 .958 .965 (.953) | [−0.022, +0.074] | NEGATIVE | .96–.97 / .92 |
| Timestamp | 268 (23) | TIME_V10_ENTROPY 0.745 | .806 .715 .778 .750 (.762) | [−0.257, +0.219] | NEGATIVE | .68–.89 / .90 |
| TOD (no approve) | 239 (30) | TOD_T1 0.155 | .326 .444 .239 .267 (.319) | [−0.011, +0.241] | NEGATIVE | .25–.46 / .17 |
| IntegerOU | 312 (37) | INT_V11 0.215 | .301 .309 .355 .349 (.329) | [−0.034, +0.225] | NEGATIVE | .21–.30 / .05 |
(UnusedReturn seeds 1–3 lower bounds: +0.009, +0.019, +0.026.)
- Under A6 no class is POSITIVE: the worst seed's lower bound is ≤ 0 everywhere. But every class's model beats its best rule on
  average (UR +0.04, TOD +0.16, IntegerOU +0.11, Timestamp +0.02), in 3/4 (UR), 2/4 (TOD), 2/4 (IntegerOU, at ~0) seeds with a
  positive lower bound; seed variance and few gold positives (23–37 outside UR) decide the verdict.
- Era check (A7): no shortcut. Era-only AUC 0.45–0.65; the model's gain over RULE-BEST holds inside the ≥ 0.8 stratum for UR, TOD
  and IntegerOU (Timestamp: model ≤ rule there).
- Secondary (single seed, not decision-bearing): UR agreed-only 0.969 [+0.031, +0.089]; UR-strict 0.914; TOD+approve 0.434
  [+0.142, +0.454]; TOD agreed-only 0.449; IntegerOU agreed-only 0.283; IntegerOU+recipient 0.282.

## Addendum A9 (2026-12-15, BEFORE wave 2 is sampled or rated) — wave 2: Reentrancy, AccessControl, DoS (incl. DoSGas), CallToUnknown
Requested by the user via the formal peer ("sao giờ còn có 4 nhãn"); same protocol as wave 1 unless stated. Builder build_pool_w2.py.
- Pool per class (target 800): A = family-disjoint trainset rows (class positives / neg_fix, rows where a v10 rule OR a sigmine
  facts signature of the class fires (sigmine_v5/out/firing.tsv), 20% rule-silent OtherLogic with a class site); B = smartscan fill
  (same exclusions as wave 1; v10 class-rule hit, or class site without a hit at 20%). Sites: Reentrancy = value call / call with
  value / safeTransfer / _safeMint / onERC*Received; AccessControl = writes or calls on owner/admin/role/minter/mint/burn/initialize/
  selfdestruct/upgradeTo/withdraw*; DoS = loops (for/while) or require/assert around an external call or transfer; CallToUnknown =
  low-level .call( / .delegatecall( / .staticcall(.
- QC: Reentrancy = agreed Reentrancy items of human_gold_v4 and v5, DEV split only; AccessControl = agreed AccessControl items of
  human_gold_v5, DEV split only. Those QC items are thereby removed from every later evaluation (their kits' hold items remain
  evaluation gold). DoS and CallToUnknown have no agreed gold: their batches carry no QC; the gate per batch is inter-rater AC1 ≥ 0.60
  instead (else re-rate once). This weaker gate is reported with every DoS / CTU label.
- DEFINITIONS per batch from human_gold_v1/build_kit.DEF (AccessControl, Reentrancy, DoS, CallToUnknown = the strict CTU text of
  107624e), asserted. DoSGas rows are pooled under DoS.
- Mechanism tags (regex, first match wins, scored like A2): Reentrancy {trusted_callee (callee a constant/immutable/owner-set
  state address), caller_control_before_update (value call to msg.sender or a parameter, then a state write), read_only (view/pure
  function), cross_function, other}; AccessControl {tx_origin_auth, initializer, unguarded_mint_burn, unguarded_owner_write,
  per_user_write, other}; DoS {push_payment_loop, unbounded_loop_gas, external_call_revert, other}; CallToUnknown {delegatecall_param,
  arbitrary_target, arbitrary_calldata, other}. A tag is held as a sub-label only if the user or a later addendum says so.

## Addendum A10 (2026-12-15, wave 2 built, BEFORE rating)
build_pool_w2.py at 1069b2e (--target 800 --max-files 8000). Pools (smartscan rule-hit supply ran out for every class):
Reentrancy 387 (A: pos 7, hit 44, silent 10; B: hit 178 = all, site-silent 148) — 3 batches, QC 113 items (v4+v5 dev);
AccessControl 299 (A: pos 33, neg 5, hit 14, silent 13; B: hit 87 = all, silent 147) — 3 batches, QC 40 items (v5 dev);
DoS 582 (A: pos 46, neg 43, hit 40; B: hit 319 = all, silent 134) — 4 batches, AC1 gate; CallToUnknown 151 (A: pos 5, hit 6; B: hit
133, silent 7) — 2 batches, AC1 gate. Note: as in wave 1, the B rule-silent quota is 20% of the target fill, not of B actually used,
so when rule hits run out the rule-silent share is higher (AccessControl 160 of 299, Reentrancy 158 of 387); reported per stratum.

## Addendum A11 (2026-12-15) — user definition decisions (this session, verbatim "1,2,3 có")
1. The ERC20 approve race (allowance overwrite in approve()) counts as TOD: TOD_APPROVE labels are TOD labels from now on.
2. UnusedReturn: a raw ERC20 transfer whose bool is dropped counts as VULN even for a protocol-fixed token / admin path.
3. UnusedReturn: an unchecked send/call as the last statement counts as VULN.
Still open: IntegerOU recipient-side add (IntegerOU_RECIPIENT_ADD) and IntegerOU_PPS stay held. Decided AFTER the A8 results were
seen: A8's verdicts are not re-scored; the TOD+approve A8 numbers stay secondary. The decisions apply prospectively (v6, rule work).

## Addendum A12 (2026-12-15, BEFORE any wave-2 batch is scored; raised by the formal peer from rater notes)
- Kit defect, AccessControl: for pre-0.5 code whether `function Foo()` is the constructor depends on the contract name, which items do
  not show. New AC tag named_ctor_candidate (first match: pragma < 0.5, capitalised function name, writes an owner/admin variable, no
  modifier); those items become sub-label AccessControl_NAMED_CTOR and are NOT AccessControl training labels. Future AC kits show the
  enclosing contract name in the item header (part of the semantics, not a hint).
- CallToUnknown: an item with any UNSURE answer stays unlabelled (no tie-break: the third rater lacks the same callers); later CTU
  kits include the external callers of internal/private helpers.
- Wave-2 scoring: score_batches.py --wave 2 (out/wave2/); batches without QC pass when inter-rater AC1 ≥ 0.60 (A9).

## Addendum A13 (2026-12-15) — wave-2 final labels (AGENT_LABEL; scorer --wave 2 at d78ff61)
- Sonnet QC (A5 gate ≥ 0.85): Reentrancy 42/45 (0.933), AccessControl 37/40 (0.925) → pass. DoS / CTU have no QC: their tie-break
  votes rest on the batch AC1 gate only (A9). Every wave-2 batch passed (QC 0.93–1.0; AC1 0.94–1.0).
- Labels VULN / SAFE / unlabelled (third-rater share of VULN):
  Reentrancy 18 / 365 / 4 (9 of 18 VULN decided by Sonnet) — by tag: caller_control_before_update 6/13, trusted_callee 4/146, other
  8/204; AccessControl 68 / 199 / 2 (5 by Sonnet) + held AccessControl_NAMED_CTOR 2 / 28 — by tag: unguarded_mint_burn 15/44,
  unguarded_owner_write 13/26, initializer 7/0, tx_origin_auth 5/6, other 28/110; DoS 88 / 491 / 3 (7 by Sonnet) — push_payment_loop
  78/188, external_call_revert 4/210, unbounded_loop_gas 4/24; CallToUnknown 15 / 122 / 14 (14 UNSURE unlabelled, A12) —
  arbitrary_target 13/60, delegatecall_param 2/21.
- Open definition questions for the user: unguarded initialize() on clone/upgradeable code (7 VULN here); CEI on an admin-configured
  generic ERC20 that could be a hook token (~16 Reentrancy items, rated SAFE now).
- Protocol note: the Sonnet tie-break rater once ran `ls ..` in the CTU folder (listing of the parent scratchpad, names only); the
  permission classifier denied it, it was not retried, and no file outside its folder was read.

## Addendum A14 (2026-12-16, BEFORE wave 3 is sampled or rated) — wave 3 from Zellic D2 (modern era)
Basis: PREREG_zellic_d2_intake.md (69751eb); user approval of agent labels at scale; design agreed with the formal peer.
1. Split first: a D2 contract key is in the LABEL part iff int(sha256(key + '20261216'), 16) % 10 < 6, else in the EVAL RESERVE
   (~40%). Reserve contracts are never labelled for training; they are the modern-era family-disjoint evaluation of the retrain.
2. Exclusions (intake §2): the sealed contract is dropped; every function listed in zellic_d2_fn_hits.tsv with a protected set
   (pairs_v3_*, gate98_t2, dhl_2025) is dropped by (key, file#source, name) — overloads with the same name are dropped too
   (conservative); trainset_v1-only hits may enter label pools. Functions are enumerated exactly as zellic_fn_hits.py does
   (check_external_pool.sources_of, build_pick_v1.functions/func_text); interfaces and functions without a body are skipped.
3. Classes, in priority order: Reentrancy, CallToUnknown, TOD, IntegerOU, AccessControl, DoS, UnusedReturn, Timestamp. Per class
   target 300 items from the label part: 60% targeted (a v10 class rule fires on the source, RULES_V10=1, or the class's targeted
   pattern: Reentrancy = value/hook call to msg.sender or a parameter followed by a state write; IntegerOU = unchecked block, narrowing
   cast or assembly arithmetic; TOD = swap/price/reserve/slippage/deadline/bid/claim/approve; CTU = low-level call/delegatecall with a
   parameter target or data; AC = owner/role/mint/burn/initialize/upgrade writes; DoS = loop with an external call or require around
   one; UnusedReturn = bare transfer/transferFrom/send/call statement; Timestamp = block.timestamp compare in a paying function),
   20% class site without a rule hit, 20% uniform random over all public/external non-view functions of the label part
   (prevalence estimate, reported separately). ≤ 3 functions per contract per class.
4. Item format: the gold-kit format plus the enclosing contract name in the header and up to two same-source callers of the
   function (each ≤ 1500 chars) under "Callers (context, not judged)". DEFINITIONS from build_kit.DEF (asserted per class).
5. QC and gates as waves 1–2 (480 dev for IntegerOU/TOD/Timestamp/UnusedReturn; v4/v5 dev for Reentrancy/AccessControl; DoS and CTU:
   AC1 ≥ 0.60). Acceptance, Sonnet tie-break (A5 gate), mechanism tags (A2, A9, A12) unchanged.
6. The retrain recipe (smartscan-only / smartscan+D2 / D2-only arms, evaluation on the D2 reserve and the agent-gold kits, era strata)
   is frozen in a later addendum before any training.

## Addendum A15 (2026-12-16, wave 3 built, BEFORE rating)
build_pool_w3.py at f2a31fd. D2 label part: 39,241 contract functions (dropped: 20,948 protected-set functions, 14,142 outside a
`contract`, 884 reserve sources, the sealed contract); v10 rules ran on 2,957 sources (1 failure). Picked per class (targeted =
rule hit + targeted pattern / site-silent / uniform): Reentrancy 300 (160+20/60/60), CallToUnknown 242 (180/2/60; site pool
exhausted), TOD 300 (64+116/60/60), IntegerOU 300 (43+137/60/60), AccessControl 300 (12+168/60/60), DoS 240 (176+4/0/60; no site pool
beyond the targeted one), UnusedReturn 300 (143+37/60/60), Timestamp 300 (13+167/60/60). 22 batches, 2,282 pool items + QC
(Reentrancy 113, TOD 47, IntegerOU 55, AC 40, UR 54, Timestamp 59; DoS / CTU AC1 gate). 2 QC items show "contract: (unknown)"
(their trainset file did not resolve the function) — a weak QC tell, recorded.

## Addendum A16 (2026-12-16, BEFORE any wave-3 batch is scored; requested by the formal peer)
(a) Modern-era prevalence per class is estimated from the D2_uniform stratum ONLY (agreed + third-rater labels), reported with a
    Wilson 95% interval; the targeted / site strata are never used for prevalence.
(b) A class with fewer than 30 agreed-or-third-rater VULN in the D2 label part has its D2-only and smartscan+D2 retrain arms reported
    as descriptive only (no decision), in the later retrain addendum.
(c) Protocol note: the Opus TOD rater briefly wrote a temporary file to /tmp/x1 (outside its folder) and deleted it; it reports no
    reads outside its folder.
(d) Scoring: score_batches.py gets --wave 3 (out/wave3/, KEY_agent_labels_w3.tsv, pool_items_w3.jsonl.gz), same gates.

## Addendum A17 (2026-12-16, before wave-3 labels are used; raised by the formal peer)
- Wave-3 TOD tie-breaks: all 11 Sonnet VULN verdicts assume that a swap / addLiquidity helper NOT shown in the item uses a zero
  minOut (7 at low confidence) — a verdict on unseen code, which the protocol requires to be UNSURE. These items are set to
  unlabelled (how = unlabelled_assumption); they form no training label. TOD wave-3 VULN without them: 30 agreed (rule-hit 16,
  targeted 13, uniform 1), exactly the A16 floor.
- Future TOD kits include the body of same-contract helpers the function calls (bounds often live there), not only callers.
- Other wave-3 tie-breaks merge normally (AC 2 VULN / 6 SAFE / 1 UNSURE, DoS 1 / 3, IntegerOU 0 / 1, UR 0 / 1).

## Addendum A18 (2026-12-16, BEFORE any retrain run) — retrain arms and the modern-era evaluation (v7)
Wave 3 final (Reentrancy 3 / 292 + 5 tie-break pending; TOD 30 agreed VULN per A17; UnusedReturn 124; others ≤ 7).
1. Classes: UnusedReturn and TOD are decision-bearing (≥ 30 wave-3 VULN, A16). Timestamp, AccessControl, DoS, Reentrancy,
   CallToUnknown, IntegerOU: descriptive only (D2 arms not run for classes with < 10 wave-3 VULN; reported as such).
2. Training labels (AGENT_LABEL, agreed + third-rater except A17's unlabelled items; definitions of A11: TOD includes TOD_APPROVE,
   UnusedReturn all tags; IntegerOU sub-labels and AccessControl_NAMED_CTOR stay held), minus every row/family of any evaluation kit
   (480, 714, v2_66, human_gold_v3–v6) and minus QC items:
   - arm S   = waves 1–2 labels (smartscan + family-disjoint trainset);
   - arm S+D = arm S + wave-3 labels (D2 label part);
   - arm D   = wave-3 labels only.
   Each arm: UniXcoder recipe of mutation v2 §3, seeds 20261215, 1, 2, 3; model = mean of the four sigmoids (declared up front).
3. Evaluation E1 (modern era, family-disjoint): a new kit v7 from the D2 EVAL RESERVE (never labelled for training), per decision
   class: S1 = union of the top-20 reserve functions of each arm (deduplicated; weight 1), S2 = 40 uniform among reserve functions where a
   v10 class rule fires, S3 = 60 uniform among the class's reserve candidates (targeted ∪ site ∪ public non-view functions); ≤ 3 per
   contract per stratum; the same exclusions as A14; contract name + callers + same-contract helper bodies in items (A17); two raters +
   Sonnet tie-break (A5 gate) + QC. Metric: inverse-probability-weighted AP, family-cluster bootstrap within strata (v6 A2).
   Evaluation E2: the existing agreed agent-gold kits of the class (as A6), with the A7 era strata.
4. Decision per class (E1): POSITIVE iff arm S+D's weighted AP minus max(RULE-ANY, RULE-BEST, RULE-LABEL for UnusedReturn) has a 95%
   lower bound > 0; a class with < 30 agreed VULN in its v7 items is underpowered (no decision). Secondary (reported, not decisions):
   S+D vs S and D vs S on E1 and E2; precision@20 per arm in S1.

## Addendum A19 (2026-12-16, after the A18 arm training, BEFORE any v7 item is sampled) — v7 kit implementation
E2 results were seen (E2 is secondary); E1 sampling and every E1 label are still unseen. Fixes A18 §3 details, nothing else:
1. Population per decision class = reserve functions (retrain_v7 --enumerate: 25,309) that are class candidates (targeted ∪ site ∪
   public non-view, as build_pool_w3) or carry a v10 class finding in their line range (v10 analyzer run on the reserve sources, as
   wave 3; cache out/v7/d2_rules_reserve.jsonl.gz). Dropped first: reserve functions whose whitespace-normalised code equals any
   training-label item's code of the class (any wave) — no memorised items in the evaluation.
2. Strata are a partition: S1 = union of the top-20 of each arm (S, S+D, D; 4-seed mean), walking each arm's ranking and skipping a
   contract that already holds 3 S1 items, weight 1; S2 = 40 uniform from (rule-hit − S1), S3 = 60 uniform from (population − S1 −
   rule-hit); ≤ 3 per contract per stratum; IPW weight = stratum pool / stratum sample. Seed 20261217. Family = D2 contract key.
3. Definitions: the wave-3 text (build_kit DEF) plus, for UnusedReturn, the A11 sentences (dropped bool of a raw ERC20 transfer is
   VULN even for a protocol-fixed token / admin path; an unchecked send/call as the last statement is VULN). TOD's text already names
   the approve race.
4. QC: 15 agreed 480-dev items per class (as wave 3, contract name + callers), weight 0. Tie-break: Sonnet 5.5 (A5 QC passed: UR 0.944,
   TOD 0.979) on every non-agreed item; majority of three, else unlabelled; A17 applies (assumption-based TOD VULN → unlabelled).
5. Comparators on the function: RULE-ANY = any v10 class finding; RULE-BEST = the single class rule pid with the best weighted AP on
   the v7 items (chosen on the evaluation items — favours the rules); RULE-LABEL = RET_V11_USER_TOKEN (UnusedReturn).
6. The kit and its items stay local (D2 licence unverified): out/v7/kit/ (gitignored); KEY-free rater copies in
   mutation_v1/out/ratekits/v7_rater{1,2}/.

## Addendum A20 (2026-12-16, rater 1 done, rater 2 not started, no v7 score computed) — v7 rater 2 model
Rater 2 (Fable 5.1) hit the account's Fable usage limit before rating any item (0/318 answers). User decision (this session):
rater 2 = a fresh, isolated Opus 5.5 context (KEY-free folder only), tie-break unchanged (Sonnet 5.5). Caveat recorded: both raters
share one model, so their errors are correlated; v7 AC1 is not comparable to earlier waves and agreement is an optimistic quality
signal. The A18 §4 decision rule is unchanged; the result is reported with this caveat.

## Addendum A21 (2026-12-16) — v7 E1 result (scored once, score_v7.py 546efaf; raters r1 = r2 = Opus 5.5 per A20)
Labels: Opus–Opus AC1 0.978 (same-model, optimistic); QC 14/15 per rater per class; Sonnet tie-break on 27 non-agreed items:
25 UNSURE -> unlabelled (all TOD), 2 decided (UR). UR 142 labelled / 51 VULN; TOD 121 labelled / 56 VULN.
Decision (A18 §4), weighted AP, family-cluster bootstrap:
- UnusedReturn: S+D 0.856 vs max rule 0.498 (RULE-ANY; RULE-LABEL 0.049, RULE-BEST EXC_006 0.328); diff +0.370 [0.184, 0.548] -> POSITIVE.
- TOD: S+D 0.945 vs max rule 0.620 (RULE-ANY; RULE-BEST TOD_T5 0.441); diff +0.321 [0.117, 0.513] -> POSITIVE.
Secondary: arm S (no modern labels) is below the rules in both (UR 0.252, TOD 0.290); S+D − S: UR +0.595 [0.44, 0.74], TOD +0.655
[0.45, 0.84]; arm D: UR 0.732, TOD 0.992. Precision@20 in S1: UR S 10, S+D 20, D 19; TOD 20/20/20. S3 random: 0/60 VULN in both
classes (population prevalence outside S1 ∪ S2 is not resolved; one-sided 95% upper bound ≈ 5% of ~7.8k functions per class).
Exploratory sensitivity (not pre-registered; scratch script, reported for honesty):
- Content: TOD VULN = approve race 21 + meme-token swapTokensForEth/addLiquidity with amountOutMin 0 ~ 28 (50 contracts);
  UR VULN = swapBack low-level call success unchecked 15 + raw ERC20 transfer bool ignored etc. The gain is concentrated in a few
  high-frequency token-template patterns the v10 rules do not cover (no approve-race rule; call success assigned-not-checked).
- Near-duplicates of training items (4-gram Jaccard to the nearest training item of the class): TOD VULN median 0.76 (SAFE 0.09).
  Dropping items with Jaccard ≥ 0.8: TOD S+D 0.922 vs RULE-ANY 0.543 (36 VULN); ≥ 0.5: 0.868 vs 0.534 but only 10 VULN left.
  UR ≥ 0.5 dropped: S+D 0.793 vs 0.418 (36 VULN). Direction holds; TOD's evidence on non-template code is thin.
- TOD unlabelled-as-VULN worst case (25 items, mostly rule-hit): S+D 0.628 vs RULE-ANY 0.719 — the TOD verdict depends on the
  25 UNSURE items (verdicts that need unseen code).
Reading: POSITIVE for both classes per the pre-registered rule, with three qualifications: same-model raters, template
concentration / near-duplicates, and TOD's sensitivity to the UNSURE items. Rules for the two templates are the cheap next step.

## Addendum A22 (2026-12-16) — v7 descriptive robustness rows (peer-suggested, exploratory, after A21)
- One item per contract family (median [min, max] over 20 draws): UR S+D 0.824 [0.796, 0.858] vs RULE-ANY 0.506 [0.473, 0.557];
  TOD S+D 0.927 [0.906, 0.935] vs 0.637 [0.507, 0.722].
- Near-duplicates removed from BOTH sides (4-gram Jaccard ≥ 0.5; S+D retrained, 4 seeds): UR train 841 → 745; on all v7 items S+D
  0.850 vs 0.498; on the 117 v7 items with no training neighbour (36 VULN) 0.811 vs 0.418. TOD train 770 → 670 (positives 321 → 244);
  all v7 items 0.784 vs 0.620; the 66 items without a neighbour have only 10 VULN: 0.757 vs 0.534 (descriptive, underpowered).
Reading: UR's gain survives de-duplication essentially intact; TOD keeps its direction but drops ~0.16 AP once template
neighbours leave training — part of the TOD gain is template recall.

## Addendum A23 (2026-12-16) — user definition decisions (this session, after v8 was scored; prospective only)
1. TOD first-come displacement (buying a specific item in a Dutch auction, free claim of a chosen tokenId, first-come claims):
   VULN when an observer of the pending transaction has an incentive to take it first (the claimed / bought items differ in value).
2. TOD ERC4626 deposit/mint without a minShares bound: SAFE unless the code shows the share price / totalAssets can be moved within
   the block (donation, spot price).
3. AccessControl: an initialize() that anyone can call (no initializer modifier / flag) on clone / upgradeable code is VULN.
4. Reentrancy: CEI violation on an admin-configured ERC20 (possible hook token) is SAFE (trusted token); VULN only when the token is
   user-supplied.
Applied to future kits' DEFINITIONS and QC selection; v7 / v8 / wave 1–4 results are not re-scored. Under 1–2 the v8 TOD QC misses
(formal session's check) read: W0189 gold SAFE is now VULN-by-definition (raters right), W0081 gold VULN consistent, W0241 gold SAFE
consistent (r1's VULN wrong); i.e. the low TOD QC was definitional, not rater drift.
Also (formal check of v8 A2): for UnusedReturn the max rule is V12-ANY (0.953); the union 0.850 is lower because v10 adds false alarms.

## Addendum A24 (2026-12-16) — TOD_010 comparator sensitivity (Track 1 of the Codex runbook; exploratory, descriptive)
Written after the run was launched but BEFORE any of its output was read (no output file existed). Not a decision; v7 A21 and
v8 A2 verdicts stand unless stated here as a sensitivity row.
- Re-run the v10 analyzer (RULES_V10=1) WITH V4_TOD010=1 on the D2 sources of every v7 and v8 TOD item only (no resampling, no
  re-rating; separate work dir; scratch script, local tree untouched — the Codex branch's build_kit_v7/score_v7 changes are NOT
  merged, so its F1 (hard-coded V4_TOD010 in reserve_rules) and F5 (literal '\\t' parsing) do not affect this tree).
- Report per kit: TOD_010 hits (VULN/hits), wAP of TOD_010, RULE-ANY10 ∪ TOD_010 (v7, v8), V10∪V12 ∪ TOD_010 (v8), and model
  (v7 S+D, v8 S+D+W4) minus max over these rule scores with the family-cluster bootstrap. TOD_010 stays disabled in production.
A24 result (2026-12-16; committed analyzer sha256 76c0b203…, unchanged during the run; an earlier run without python -I produced only
failing workers and was discarded): with RULES_V10=1 + V4_TOD010=1 under the production flag set (FLAGS_V9, RULES_TOD_V2=1) TOD_010
fires on 0 of the v7 / v8 TOD items. Direct test on a minimal ERC20 approve: RULES_TOD_V2=1 → TOD_T1 only; RULES_TOD_V2=0 → TOD_010.
So in production the approve-race slot is TOD_T1 (tod_v2), which is already in the v7 / v8 comparators; TOD_010 cannot co-fire and the
sensitivity is uninformative. Rows: v7 model 0.945 vs max rule 0.620 (+0.330 [0.117, 0.537]); v8 0.977 vs 0.755 (+0.227 [0.072, 0.408])
— unchanged verdicts. (v8 also carries the v12 approve-race rule, precision 10/10 in S2.)
