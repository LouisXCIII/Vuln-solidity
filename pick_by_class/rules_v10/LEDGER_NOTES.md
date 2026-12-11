# Rule error ledger: research notes (loop: run → record FP/FN → why → theory/tools → fix → re-measure)

## 2026-12-08 · SEM_INT (IntegerOU), ledger v10_pc2 dev: 9 TP / 720 FP (P 0.012)
- **Why it fails:** flags every arithmetic BinaryOperation without SafeMath, including ≥0.8 checked arithmetic,
  `>>`, `/`, `%`, loop counters and subtractions already guarded by `require(a >= b)` / `if (b > a)`.
- **Theory:** Osiris (Torres et al., ACSAC 2018), IntScope (NDSS 2009), SWC-101 and the Solidity 0.8 checked-arithmetic semantics.
  Overflow is a vulnerability only when (1) it can wrap: pre-0.8 or `unchecked`; (2) an operand is attacker-influenced; and
  (3) the result reaches a sensitive sink (storage balance, transfer amount, bound check). Slither ships no generic overflow
  detector for this reason.
- **Unique TPs lost (7 dev):** mostly the *checked-underflow revert* sub-pattern in ≥0.8 code, e.g. `block.timestamp - last`
  with `last` in the future, or `a - b` where b can exceed a. That is a DoS-by-revert pattern, not a wrap.
  → TODO: a separate rule INT_V10_CHECKED_UNDERFLOW (subtraction of two independently-updated state values with no ordering guard).
- **Fix:** dropped under RULES_V10 (vulnerability_analyzer.py, analyze_functions filter).

## 2026-12-08 · CTU_002 (CallToUnknown), ledger v10_pc2 dev: 1 TP / 377 FP (P 0.003)
- **Why it fails:** the regex `I[A-Z]\w*(x).f(...)` matches any typed-interface call whose return value is unused. That is
  CWE-252 (unchecked return), not CallToUnknown.
- **Theory:** the strict CTU definition (memory ctu-strict-definition): the attacker controls the call target or the calldata
  (Slither controlled-delegatecall / arbitrary-send; SWC-112). A fixed function on a typed interface is not CTU.
  Remapped to UnusedReturn it would still score P ≈ 0.05.
- **Fix:** dropped under RULES_V10.

## 2026-12-08 · TIME_003 (Timestamp): 17 TP / 270 FP; TIME_001: 88 TP / 334 FP (dev)
- **Why it fails:** TIME_003 matches every use of `block.timestamp`/`now` (a usage rule, originally CWE-477 "deprecated now").
  TIME_001 matches any `require/if` containing the timestamp, i.e. ordinary deadline checks.
- **Theory:** SWC-116 (block values as a proxy for time), SWC-120 (weak randomness from chain attributes) and Consensys best
  practices ("15-second rule"). Since the Merge, timestamp = genesis + 12·slot, so a proposer cannot shift it within a slot.
  Timestamp dependence is a vulnerability only when the timestamp is (1) entropy (hash, %, or division feeding a winner),
  (2) compared with == / !=, or (3) compared on a window ≤ ~15 min. Deadline checks in days are not vulnerable.
- **Label finding:** TIME_001's 79 unique dev TPs are mostly CGT rows like `require(now < PRESALE_END)`. Under SWC-116 these are
  not vulnerabilities, so the CGT Timestamp positives mix a usage definition with a vulnerability definition. That is an era
  shortcut (old code = positive). → needs the user's decision and a human blind check before any Timestamp label is used.
- **Fix:** TIME_003 dropped under RULES_V10; new TIME_V10_ENTROPY / TIME_V10_EQ / TIME_V10_SHORTWIN in rules_v10_extra.py.
  Unit test: entropy (sha3(ts), ts/2 → win, local t % 10), ==, `< 30 seconds`, `<= 600` all fire; `>= 7 days`,
  `>= 7 * 86400`, `now < end` and plain stamping stay silent. TIME_001 is kept for now, pending the label decision.

## 2026-12-08 · TOD misses (FN), ledger v10_pc2 dev: 173
- Sources: erebus 74, audit_sherlock 68, forge 14, audit_code4rena 10, pairs_v3 7.
- **Erebus 74:** router/aggregator functions that appear inside MEV transactions. Being used in an attack is not the same as
  containing a TOD flaw → pending the user's decision to exclude them from TOD positives.
- **Audit rows with a TOD-type title (~45):** front-run on price change 19, missing slippage 12, sandwich 6, deadline 3,
  auction/bid 3. These are the real recall targets; TOD_V10_SLIP_* / DEADLINE / DEFI_ZERO address part of them (see v10_pc4).
- **Audit rows whose title is not TOD (~30):** "erc20 return values not checked", "wrong modifier on liquidate", "division error",
  "accounting issue in _claimInternalRewards", "setFee can be 100%"… These are mislabelled (logic/access control/unchecked return
  filed under TOD) → candidates for relabel_tod_v1 (same procedure as relabel_dos_v1), via an independent blind agent audit.
- **Theory for the real misses:** Sailfish (S&P'20) event-ordering hazards, Nyx (S&P'25) and the Consensys/SWC-114 front-running
  taxonomy: displacement, insertion (sandwich), suppression. Rule shape: a state-dependent price/amount read in the victim
  function, with no user-supplied bound (minOut/maxIn/deadline) that is checked against the executed amount.

## 2026-12-08 · Blind audit v1 (independent agent, 120 items, code + SWC definition only; blind_audit_v1/)
| rule | dataset POS: VULN/SAFE/UNS | dataset NEG: VULN/SAFE/UNS | agent precision |
|---|---|---|---|
| TIME_001 | 0/15/0 | 0/15/0 | 0.00 |
| DOS_V10_PUSH_OTHER | 1/7/2 | 0/10/0 | 0.06 |
| DOS_V10_PUSH_ADMIN | 1/6/1 | 0/6/1 | 0.08 |
| RET_002 | 2/6/0 | 0/7/0 | 0.13 |
| REEN_V10_R1 | 8/4/1 | 0/10/2 | 0.36 |
| RET_001 | 2/6/0 | 4/3/0 | 0.40 |
- **Timestamp labels:** all 15 dataset-positive items are ordinary deadlines (sale windows, vesting, expiry), with 0 VULN under SWC-116.
  The Timestamp positives encode "uses time", not "time-dependence vulnerability". → TIME_001 must go (replaced by TIME_V10_*);
  Timestamp positives need relabelling with the SWC-116 definition before any training.
- **DoS:** the push rules fire on balanceOf reads, approvals and admin/keeper-only calls. The only true pattern is a revert on a send
  to an attacker-controlled recipient (inside a loop over a list that list members can grow) → DOS_V10_PUSH_* go to anchor-only;
  new rule DOS_V10_PUSH_REVERT: transfer/send/call-with-require to a list element, inside a loop over a list anyone can grow.
- **UnusedReturn:** false alarms on safeTransfer*, ERC721 transferFrom (returns nothing), void-returning calls (mint, checkpoint,
  WETH withdraw), and approve. True positives all share one shape: a raw ERC20 transfer/transferFrom/send whose bool is ignored,
  with accounting updated as if it succeeded. 4 dataset NEGATIVES are real unchecked transfers → label noise in hard negatives.
- **Reentrancy:** dataset positives confirmed 8/12. Rule FPs = calls to trusted protocol contracts (Convex/Aura, Lido, ICHI, veToken)
  or calls inside nonReentrant functions. True patterns: ERC1155/721 mint hook before a rewardDebt update, ETH sent before
  the balance/index write, refund-before-overwrite in a bid.

## 2026-12-08 · TOD label audit (independent agent, 244 non-Erebus TOD positives; pick_by_class/relabel_tod_v1/relabel_tod_v1.tsv sha 709d3a9e)
- TOD 109, TOD_OTHER_FN 7, NOT_TOD 126 (Logic 56, Other 48, AccessControl 7, DoS 7, Oracle 4, IntegerOU 2, UnusedReturn 2), UNSURE 2.
  By source: code4rena 22/35 TOD, sherlock 76/163, forge 6/31, pairs_v3 5/15. Only 45% of the TOD positives are TOD.
- The label travels with the audit report, not with the finding: a function inherits TOD when some other finding in its report was TOD.
- TOD subtypes: sandwich_slippage 47, other (front-run of a parameter or state change) 28, missing_deadline 18, displacement 5,
  price_update_frontrun 5, approve_race 2, first_depositor 2, auction_bid 1, liquidation_frontrun 1.
- **Rule recall on verified TOD only** (v10_pc2): dev 26/62 = 0.42 (was 0.25 on raw labels), hold 13/47 = 0.28.
  By subtype (dev): missing_deadline 9/11, sandwich_slippage 16/32, other 1/12, price_update_frontrun 0/3, displacement 0/2.
  Slither: 0 on every subset (no TOD detector).
- Next: the sandwich_slippage misses (16 dev) and the "front-run of a parameter change" family; the harness must read relabel_*_v1.tsv.

## 2026-12-08 · Wake 5.0 (wake_v1; 21 batches of 150 files, batch 16 killed after 14 min at 100% CPU and still to redo)
- Dev precision: reentrancy 8/125 (0.06), unchecked-return-value 12/74 (0.16), unsafe-erc20-call 12/63 (0.19), tx-origin 0/7.
  Not better than v10 on any class.
- Learned from its unique TPs: v10 RET rules miss the plain `ERC20(divider.pt(..)).transfer(receiver, x);` with no SafeERC20,
  i.e. a cast-expression receiver → add it to the strict UnusedReturn rule. Wake's unique Reentrancy hits are calls into
  Aura/automation vaults (trusted-protocol calls that the blind auditor judges SAFE), so they are not copied.

## 2026-12-08 · Securify2 source study (tools/securify2/src, souffle_analysis/patterns/*.dl)
- TODAmount / TODReceiver: an external call with value ≠ 0 whose amount / receiver is dataflow-derived from a storage load that
  `mustDependOnPrecedingTransaction` (storage another transaction can write) or from a balance. TODTransfer: whether the
  transfer executes depends on such storage. Compliant when the dependency is impossible (may-analysis empty).
- Limits: ETH transfers only (2018-era TOD). It does not model DeFi sandwiches (token amounts computed from manipulable
  reserves with no user bound), which are 47/109 of the verified TOD labels.
- Reusable idea → rule TOD_V10_PARAM_FRONTRUN: a value used for a user-facing amount/price/fee/limit in function F is read from a
  storage variable that an admin/other public function G writes with no delay/timelock, and F takes no user bound for it
  (targets the "front-run of a parameter change" family, rule recall 1/12).
- Also to mine: unrestricted-write.dl (AccessControl: a storage write reachable by any caller, not guarded by a caller check)
  and unrestricted-ether-flow.dl.
- Running it: one image per solc version (Dockerfile ARG SOLC, default 0.5.12) → only 0.5.x files; Docker root /home has 13 GB free.

## 2026-12-09 · Round 3 result (v10_pc5) and clean-label scoring (build_ledger.py --clean: relabel_tod_v1, relabel_dos_v1, relabel_time_v1)
- Dev on cleaned labels, v10_pc4 → v10_pc5: UnusedReturn R 0.72→0.54, P 0.24→0.44 (RET_V10_ERC20 42 TP/33 FP); DoS R 0.22→0.09
  (PUSH_* dropped; the blind audit had found 13/15 of their "TPs" SAFE); Reentrancy 0.71/0.09 → 0.69/0.10; others unchanged.
  Slither on its 30% compilable subset: Reentrancy 0.89/0.10, UnusedReturn 0.84/0.30, DoS 0.32/0.17.
- Timestamp recall on the raw labels fell 0.55 → 0.05: expected, because the raw positives are deadline checks (blind audit 0/15 VULN).
  The independent relabel_time_v1 audit is running.
- DoS clean positives are mostly "logic revert" (180): project-specific implementation bugs ("always reverts because of a wrong call") with
  no shared signature. No rule (ours, Slither, Wake, commercial) can catch them; they are left to the model and humans. Rule-able
  sub-patterns: DOS_V10_STRICT_BAL (SWC-132, exact equality on own balance) and DOS_V10_APPROVE_NONZERO (USDT-style approve) — added,
  unit tests pass.
- Reentrancy label policy (unchanged from RULES_Reentrancy §7, reconfirmed by blind audit v1): LABEL = R1/R2/R3 with kind call/hook,
  untrusted target, direct; R1 typed (dev 14 TP / 113 FP; target class does not separate TP from FP) = anchor only. Whether a typed
  target can re-enter depends on which deployed contract it is (Lido/Convex vs a user-chosen token), which is not decidable from one file.

## 2026-12-09 · Timestamp label audit (independent agent, all 291 Timestamp positives; relabel_time_v1/relabel_time_v1.tsv sha 2af19c90)
- ENTROPY 15, DEADLINE_ONLY 145, NO_TIME 129, UNSURE 2, EXACT_EQ 0, SHORT_WINDOW 0. Only 5% of the Timestamp positives are SWC-116/120.
  282 of the 291 rows come from CGT.
- NO_TIME (129): no timestamp at all; block.number deadlines/windows, or blockhash/block.number randomness. The labeller treated block.number
  as time dependence. The blockhash/block.number randomness rows are Weak Randomness (SWC-120), not Timestamp → supports
  splitting a separate BadRandomness class (decision D24, the user's call) instead of folding it into Timestamp.
- DEADLINE_ONLY (145): ICO/presale windows, date bonus tiers, lock-ups, refund/swap expiry, rate limits in hours/days, timestamps only
  recorded/emitted. Oraclize random queries use the timestamp only as a nonce (benign).
- Consequence: a model trained on the raw Timestamp labels learns "old crowdsale code with now" (an era shortcut, matching the
  INDEP72 C-view AUC 0.235 finding). Use only the 15 ENTROPY rows (+ rule-verified entropy/equality hits) as positives.

## 2026-12-09 · AccessControl label audit (independent agent, 152 AC positives; relabel_ac_v1/relabel_ac_v1.tsv sha dec23d7b)
- AC 65 (MISSING_CHECK 34, IDOR 13, WRONG_CHECK 9, UNPROTECTED_INIT 5, CALLBACK_AUTH 3, SIGNATURE 1), AC_OTHER_FN 5, NOT_AC 80
  (Other 61, Logic 13, DoS 4, Reentrancy 1, UnusedReturn 1), UNSURE 2. Only 43% of the AC positives are access control.
- v10_pc7 recall on verified AC (all splits): 27/62 = 0.44 (raw-label dev 0.21). By subtype: WRONG_CHECK 6/9, UNPROTECTED_INIT 3/5,
  MISSING_CHECK 13/31, IDOR 5/13, CALLBACK_AUTH 0/3, SIGNATURE 0/1. Slither on its subset: 6/22.
- Missed MISSING_CHECK/IDOR share one shape: the privileged effect sits in an internal callee (`setPoolActive → _setPoolActive`,
  `mintRebalancer → _mint`, `burn(account) → _transferFrom(account, DEAD)`, `approveToken → safeApprove(spender)`).
  → ACC_V10_DELEGATE_PRIV and ACC_V10_IDOR_FROM (AChecker/Ethainter: public, no caller check anywhere, privileged primitive or
  caller-chosen `from`). Unit tests: 5 vulnerable fire; onlyOwner, msg.sender checks, allowance checks, self-deposit/claim silent.

## 2026-12-09 · Blind audit v2 (independent agent, 140 rule hits on dev, v10_pc7; blind_audit_v2/)
| rule | dataset POS: VULN/SAFE | dataset NEG: VULN/SAFE | agent precision |
|---|---|---|---|
| RET_V10_ERC20 | 16/0 | **30/3** | 0.94 (0.71 if the 11 low-confidence "protocol's own token" cases are counted SAFE) |
| TIME_V10_ENTROPY | 5/0 | **4/1** | 0.90 |
| RAND_001 | 2/0 | 0/4 | 0.33 |
| INT_009 | 3/12 | 0/30 | 0.07 |
| INT_003 | 2/8 | 0/20 | 0.07 |
- **Negative-label contamination:** 30 of 33 RET_V10_ERC20 hits and 4 of 5 TIME_V10_ENTROPY hits on "hard negative" rows are real
  vulnerabilities. Label-based precision (0.49–0.56) understates these rules; the hard-negative pool contains real bugs.
  → RET_V10_ERC20 and TIME_V10_ENTROPY are label-grade candidates (human spot check of ~30 pending); negatives they hit must be
  dropped from the negative pool.
- **IntegerOU:** INT_009/INT_003 fire on ≥0.8 checked arithmetic, guarded subtractions, the `while (balance > x)` Ponzi pattern and
  harmless downcasts. Even the dataset POSITIVES they hit are 20/25 SAFE → IntegerOU positives are noisy too.
  relabel_int_v1 (403 positives, 2 independent agents, with file pragma) started.

## 2026-12-09 · IntegerOU label audit (2 independent agents, 403 positives with file pragma; relabel_int_v1/relabel_int_v1.tsv sha 7f857176)
- Keep (WRAP_ARITH 79, BATCH_MUL 5, UNSAFE_CAST 7, ASSEMBLY 1) = 92/403 = 23%. SAFE 290, NOT_ARITH 15, CHECKED_REVERT 5, UNSURE 1.
  By source: cve 37/85, cgt 42/277, sherlock 8/27, code4rena 1/7, forge 3/4, pairs_v3 1/3.
- SAFE groups: owner-only mintToken (~20), Ponzi/lottery enter() on capped msg.value with while-guarded subtraction (~25), transfers
  with an `a + b < a` or balance check, `+= 1` counters, `length - 1` after push, ≥0.8 checked arithmetic.
- True shapes for the strict rule: batchOverflow (`cnt * value`, SafeMath on sub/add but not on the multiply), proxyOverflow
  `_fee + _value` sum bypassing a balance check, inverted overflow/allowance checks, a check made once but subtracted in a loop,
  subtraction in a public function with no balance check, `length - 1` on an empty array, `uint i >= 0` loops, `unchecked` in ≥0.8,
  and unsafe downcasts of influenced values in ≥0.8.
- ≥0.8 checked reverts (5) are DoS candidates, not IntegerOU.

## 2026-12-09 · Blind audit v3 (independent agent, 160 RANDOM hits of 8 ACC_V10_* rules over all files, v10_pc8)
- Precision per rule: SETTER 0.25, FROM 0.21, IDOR_FROM 0.18, ACVAR 0.17, CALLBACK 0.15, EXPOSED 0.15, DELEGATE_PRIV 0.12, OBJ 0.05
  (VULN 24, SAFE 125, UNSURE 11 → 0.16 overall).
- FP causes: thin overrides delegating to super (~35), authorization inside the body (_checkAccessAllowed, _onlyAdmin, onlyOperatorRole(),
  _requireCallerIsBorrower, timelocked(), requiresTrust), initializer-style modifiers, library functions on storage pointers, and
  permissionless-by-design functions (liquidations, keepers, sync, factories, payouts to a fixed treasury).
- Fix: rules_v10_extra.acc_false_positive() applied to all ACC_V10_* in the analyzer. On the audited sample it removes 54 SAFE and
  1 VULN: precision 0.16 → 0.24. Narrow shapes on the same sample: public `_helper` 4/20, named callbacks 3/5, set* without a modifier 4/10.
- Conclusion: "permissionless by design" vs "missing check" depends on the designer's intent, which is not in the code; no rule
  (ours, Slither 0.38, Wake 0/7) separates them. Policy: ACC_V10_* = ANCHORS only. AC LABELS = the 65 verified rows of relabel_ac_v1
  plus narrow shapes after audit. Model + human review for the rest.

## 2026-12-09 · v10_pc10 (clean labels, dev) and Securify2 run
- IntegerOU after dropping INT_009/003/002 + INT_V10_UNGUARDED_SUB: recall 0.89 → 0.81, precision 0.21 → 0.68
  (INT_011 42/10, UNGUARDED_SUB 3/2, BATCHMUL 1/0). Other classes unchanged.
- Securify2 (image securify2:local built offline from source; DNS fix --network=host, souffle/solc copied in, graphviz pinned):
  5/108 files (0.5/0.6) analysed; the rest fail on compiler version (only solc 0.5.12 per image; 0.6 AST unsupported) or
  unresolved imports. Patterns on the 5: External Calls 42, Missing Input Validation 39, Unrestricted write 23, Unhandled Exception 10,
  No-Ether Reentrancy 6, TODAmount 2. Too few files to score; its value was the Datalog theory (TOD = value/receiver derived from
  storage another tx can write; unrestricted write = storage write reachable by any caller). Stopped here.

## 2026-12-10 · 4naly3er and Aderyn (n4_v1, aderyn_v1)
- Both run on the 1,007 files that compile alone (no imports, or imports fully inlined by project_context_v10). 4naly3er: 730 ok
  (solc-js 0.6.6–0.8.23; failing batches redone file by file; a watchdog killed node processes hung > 30 min). Aderyn 0.6.8:
  built from GitHub with RUSTC_BOOTSTRAP=1 (HEAD uses a nightly feature); 868 ok (failing batches split recursively;
  errors: multiple SPDX identifiers, unresolved identifiers).
- Dev clean-label precision: 4naly3er UnusedReturn 0.21–0.25, DoS approve 0.05; Aderyn UnusedReturn 0.19–0.22, costly-loop 0.17,
  reentrancy-state-change 0.05, block-timestamp-deadline 1/0. Neither beats v10. 4naly3er node_modules removed (approved), reinstall
  with `npm install --legacy-peer-deps`.

## 2026-12-10 · User decisions applied ("làm luôn")
- **D24 → split BadRandomness (SWC-120).** relabel_rand_v1/relabel_rand_v1.tsv (sha 57995723): 32 former Timestamp positives that use
  blockhash/block.number randomness with no timestamp (from relabel_time_v1 NO_TIME rows whose audit reason names randomness).
  The other 97 NO_TIME rows are block.number deadlines (not vulnerable). Timestamp keeps the 15 timestamp-entropy rows.
  measure_rules.cls_of: RAND_001 without now/block.timestamp on the line → BadRandomness (was None). build_ledger --clean applies it.
  Dev clean: RAND_001 recall 17/17, precision 1.00; Slither weak-prng 9/11, 1.00. All splits: RAND_001 30/32, 6 hits on OtherLogic negatives.
  Pipeline class map (class_map_v9_proposal 'Timestamp_if_time_source_else_None') still to be switched when labels are rebuilt.
- **Erebus TOD rows excluded** from TOD positives (router functions inside MEV transactions; build_ledger --clean).
- tools/aderyn/target (1.7 GB build intermediates) removed; the binary stays in tools/aderyn/bin.

## 2026-12-10 · v10_pc11 (clean labels incl. BadRandomness, dev)
IntegerOU R0.81 P0.68 · Timestamp R0.80 P0.47 · BadRandomness R1.00 P1.00 (17/17, RAND_001) · Reentrancy R0.69 P0.10 · UnusedReturn
R0.54 P0.49 · TOD R0.42 P0.14 · AccessControl R0.33 P0.20 · DoS R0.09 P0.10 · CallToUnknown R0.86 P0.07 · DoSGas R0.93 P0.04.
TOD_V10_USER_PARAM: no hit on labelled dev rows (rare shape; 0 hits in 400 sample files). RAND_001 on lines that hold the timestamp
stays Timestamp (5 TP / 9 FP) → anchor tier for Timestamp. Reentrancy state hazard: already R1/R2; typed-target trust needs the
deployed callee, which one file does not give → stays anchor.

## 2026-12-11 · Fix differential per v10 rule (fix_differential_v1/fix_diff_v10_rules.py; U1 pairs_v3 TRAIN only, 1,648 pairs)
Fired before the fix in a changed function, then removed or guarded after; class-matched fixes vs other fixes (Wilson 95%).
- RET_V10_ERC20: matched 8/9 = 0.89 [0.57, 0.98] vs other 12/41 = 0.29 [0.18, 0.45], ratio 3.0, CIs disjoint → second, contamination-free
  evidence next to the blind audit (0.94) → LABEL-CANDIDATE (human gold next).
- TOD_DEFI_NODEADLINE: 4/4 [0.51, 1] vs 3/41 = 0.07 [0.03, 0.19], ratio 13.7, disjoint (small n) → REVIEW (was anchor on labels: 16/38).
- DOS_003: 0/11 on DoS fixes vs 9/53 on others → does not track fixed DoS (consistent with its anchor/off status).
- Most rules have ≤ 11 class-matched observations: 1,392 of the 1,648 train fixes are OtherLogic.

## 2026-12-11 · VeriSmart clean, n=39 — independent recall check of IntegerOU (verismart_gold_v1/recall_check_intou.py)
Expert line labels (VeriSmart, S&P 2020), the 39 vulnerable functions NOT in the trainset; nothing tuned on them; frozen arm-A model
(hgb, tau_label 0.9862 from out/A_full/report.json). Recall only.
- INT_011 0.923 (36/39) · any v10 IntegerOU rule 0.949 · label model at LABEL-AGREE tau 0.923. Analyzer failed on 0 of the 39 files.
- Missed by the model: 2018-11239 transfer and 2018-13327 transferFrom (no rule fires; score 0.70), 2018-13144 transferFrom (INT_008 only; 0.976).
- Proxy only (not precision): on the 603 unlabelled functions of the same files INT_011 fires on 11.9%, the model labels 11.1%;
  those functions are not verified safe.

## 2026-12-11 · SmartBugs-curated / SolidiFI recall of the frozen rules (unified_v1/bench_recall.py; dedup vs trainset)
Caveat: both were used for anchor development in 2026-11 → development numbers, not independent evidence (VeriSmart-clean is).
Label-tier recall, SmartBugs (n): IntegerOU 1.00 (21), BadRandomness 0.91 (11), Reentrancy 0.97 (30), UnusedReturn 0.76 / any rule 1.00 (67),
Timestamp 0.17 (6), TOD 0.20 / any 0.80 (5); AccessControl no label tier, any 0.75 (20); DoS any 0.67 (6).
SolidiFI (instances / distinct snippets): IntegerOU 0.41/0.22, Reentrancy 0.19/0.14, UnusedReturn 0.26/0.20, Timestamp 0.15→0.27 after the
fix below, TOD tier 0 / any 0.40, AccessControl any 0.67.
Why SolidiFI is low — its injected snippets follow a different definition than SWC (read, counted, not tuned on):
- Timestamp-Dependency: `return block.timestamp >= N` (deadline) and `v = block.timestamp` (assignment) — not SWC-116.
- Overflow-Underflow: `uint8 v = 0; v = v - 10;` local, constant operands, result unused — not SWC-101 (also sigmine ERR-012).
- Unchecked-Send: `msg.sender.transfer(1 ether)` — transfer reverts; the snippet is an unprotected withdrawal (SWC-105), not SWC-104.
- Unhandled-Exceptions: bare `callee.send(1 ether);` — SWC-104 by the lint reading; RET_V10_ERC20 requires an accounting effect (the
  blind-audit definition), a deliberate choice.
Rule bug found there and fixed: TIME_V10_EQ missed `startTime + (5 * 1 days) == block.timestamp` (left side was limited to a bare
name). 586 SolidiFI snippets have that SWC-116 shape. Unit test: new shape caught, `last == block.timestamp` guards still skipped.
