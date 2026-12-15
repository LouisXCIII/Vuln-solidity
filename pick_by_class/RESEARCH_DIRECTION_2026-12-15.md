# Research direction after reading every session's results (2026-12-15, cloud session confident-mendel)

Sources read: main (PREREG_label_grade v1-v4 + addenda, CLEAN_LABELS_HANDOFF §5, LOCAL_RESULTS_FOR_CLOUD_2026-12-15 §1-6,
mutation_v1 PREREG + A1-A3), branches int011-viewpure, label-fusion, p5-consensus-lf, p5-step2-draft, t0-forge-weight, and
this branch's ROOTCAUSE_LEDGER G63-G87 + SCOREBOARD.md.

## 1. Where the project stands

| layer | result | verdict |
|---|---|---|
| Model (C-view v2) | GATE98 ANY-score AUC 0.27 (inverted), E3 0.55; blocks almost everything | not usable |
| Training positives | agent gold confirms IntegerOU 15/122, Timestamp 5/98, TOD 23/84, UnusedReturn 54/104 | **the bottleneck** |
| Label sources passing the agent-gold gate | RET_V11_USER_TOKEN only (46/46 dev, 20/20 hold) | 1 class of 9 has a validated source |
| Rules failing the gate | INT_011, INT_V11_USER_OPERAND, TOD_DEFI_NODEADLINE, RET_V10_ERC20, Reentrancy family agreement (2/25 audited) | anchors only |
| Mutation pilot B5 | mutants LCB 0.795 < 0.80; natural arm does not beat the rule tier | no new label source |
| This branch | label F1 gains on SmartBugs/cve/Salzano (dev, in-sample); dfhl_mech_v2 anchor reach AC 9/13, CTU 5/6, Reentrancy 7/12 | rule REACH, not yet validated labels |

The model fails because its positives are mostly not the named mechanism. More rule tuning on SmartBugs / cve / Salzano
cannot fix that (they are in-sample and use "can wrap" notions). The goal moves only when more classes get a label source
that passes the agent-gold gate, so that positives_v3 has validated positives beyond UnusedReturn.

## 2. The one idea that has worked, and where it applies next

Restricting a rule to ATTACKER-CONTROLLED PROVENANCE (who chooses the token / callee / operand / identity) turned RET_V10
(fail) into RET_V11 (pass). The raters' own reasons say the same: 30 of 41 Reentrancy SAFE verdicts were "fixed or trusted
callee"; the two VULN items were "control goes to the caller before the update". The data-flow family built on this branch
(G83-G87, parse-only solc AST, summaries across functions and the inheritance hierarchy) is provenance analysis by
construction. Candidates to send to the local dataset session for a frozen prereg + fresh decoy-mixed kit:

| class | candidate (this branch) | provenance it encodes | dev evidence here |
|---|---|---|---|
| CallToUnknown | DF_ARBITRARY_CALL | caller chooses callee AND selector/calldata (or delegatecall), no state whitelist | cve 1/1 fired = gold; Chainge, ATN; sigmine SIG_CTU_ARB_CALL 11/11 on agent gold (same idea) |
| AccessControl | DF_GUARDVAR_WRITE, DF_UNGUARDED_SETTER | anyone writes a guard / address config var (across files) | dfhl_mech_v2 ROI, DN404, NGFS, HPAY; sigmine SIG_AC_OWNER_WRITE 11/11, ACVAR_WRITE 10/10 |
| AccessControl | DF_UNAUTH_MINT | anyone raises supply for a chosen account | Shezmu, Templedao, Ak1111, Uerii (2 out of sample) |
| AccessControl | DF_ACT_FOR_PARAM, DF_UNAUTH_PAYOUT | acts for / pays a caller-chosen identity without a sender or approval tie | Bazaar, Pledge, Yodl |
| Reentrancy | Reentrancy[A] (ctx_provenance.lowval_user, G67) | value call to a USER-chosen callee, state written after | SmartBugs .848; matches the raters' VULN description |
| IntegerOU | ctx_integer.exploitable_ops_v4 (G77) | caller-controlled, not upper-bounded, not sub-protected raw op, pre-0.8 | encodes the user's "exploitable" definition; INT_V11 failed on "bounded elsewhere", which v4's bound checks target |

## 3. Proposed order of work (charter: two benchmarks, read FPs, record, revert if refuted)

1. **Package the candidates** above as code + a runner + dev numbers for the local session (they own the corpus, the raters
   and the gate). No candidate is called a label source until it passes there.
2. **Reentrancy, extend provenance to hooks** (the raters' VULN items): control passed to msg.sender / a caller-chosen
   receiver through ETH refund, `_safeMint` / `safeTransferFrom` (ERC721/1155 receiver hooks), ERC777 send, before the
   balance/flag update. Reach yardstick: dfhl_mech_v2 Reentrancy 7/12 (CAROL, uniclyNFT, Conic, PredyFinance, EarningFram missed).
3. **TOD**: only when the amount/price is read from manipulable on-chain state (pair reserves, balanceOf(pool), spot price)
   and the caller is untrusted - the local recommendation; TOD_DEFI_NODEADLINE failed at 3/45 because it asks neither.
4. **Timestamp**: TIME_V10_ENTROPY is undecided for lack of firings; it needs a corpus with more lotteries/games, not a new rule.
5. **Stop** tuning label F1 on SmartBugs / cve / Salzano (dev only) and **stop DAppSCAN** until the dataset machine checks its
   overlap with sealed_test_v2 (85 DAppSCAN projects; this branch measured 944 DAppSCAN files and read ~100 functions in G83-G87).

## 4. What success looks like (written before any of it is run)

- positives_v3: at least two more classes (CallToUnknown, AccessControl) with a label source passing the agent-gold gate.
- C-view retrained on positives_v3 is scored by the local session on its frozen external sets; SCOREBOARD.md gets its first
  model row from there.
- dfhl_mech_v2 reach does not fall for any class (veto).
