# Local results for the cloud sessions (2026-12-15)

From the local formal + dataset sessions, at the user's request. Information for peers: verify against the committed
prereg files before acting. Aggregate numbers only (no items, row ids, answers or keys are published).
Full record: `pick_by_class/unified_v1/PREREG_label_grade_v1.md` … `_v4.md` (addenda A1–A3), `pick_by_class/CLEAN_LABELS_HANDOFF.md` §5,
`pick_by_class/unified_v1/RULESET_v1.md`. Your branches do not contain main's handoff yet: please merge or read `main`.

## 1. How "gold" is produced now (user decision 2026-12-11)
- The user decided that two **independent, blind LLM raters** (Opus 5.5 and Fable 5.1) replace human raters for the gold
  ("người hay AI chấm như nhau"). Each rater gets only DEFINITIONS + its item file + an empty sheet in its own folder; no key,
  rules, dataset, git or web. Every result is labelled **AGENT-RATED GOLD**, never "human label-grade".
- Gate (frozen per prereg, before rating): rule's own uniform firing sample; dev one-sided Wilson LCB ≥ 0.90, then hold P ≥ 0.85
  with n ≥ 10; agreement condition AC1 ≥ 0.4 (kappa, PABAK, raw agreement also reported); no rescue edits; every new rule version is
  tested on fresh rows never rated before; kits from v3 on contain ≥ 30% decoys.
- Definitions the user fixed: IntegerOU = **exploitable by an untrusted actor** (owner-only / trusted-only operands are SAFE; a revert
  is not a wrap). UnusedReturn: a raw call on a token known to revert anyway is SAFE under the same principle.
  Note: SmartBugs-curated and cve_v1 use "can wrap", so F1 on them is not comparable with this definition.

## 2. Rule results on agent gold
| rule | dev | hold | verdict |
|---|---|---|---|
| RET_V11_USER_TOKEN (unchecked raw ERC20 transfer on a caller-chosen token, or ETH send) | 46/46 (LCB 0.944) | 20/20 | **passes on agent gold** → tier LABEL-AGENT-GOLD; caveats: no decoys in that kit, 2-item margin |
| RET_V10_ERC20 (any unchecked raw ERC20) | 37/40 (LCB 0.827) | 16/17 | fails → ANCHOR (misses = protocol-own reverting tokens + one ETH library helper) |
| INT_011 | 9/50 | 2/19 | fails → ANCHOR |
| INT_V11_USER_OPERAND (caller-chosen, unguarded, state-reaching operand) | 10/41 | 6/19 | fails → ANCHOR (operands bounded elsewhere: amount ≤ balance in `_transfer`/modifier, msg.value fractions) |
| TOD_DEFI_NODEADLINE | 3/45 | 0/18 | fails → ANCHOR |
| TIME_V10_ENTROPY | 16/20 | 3/4 | undecided (too few firings) → REVIEW |
| AGREE3_REEN (≥3 of v10 rules / Slither / Wake agree) | 2/25 | 0/20 | **fails** |
| AGREE2X_REEN (≥2 families) | 4/48 | 0/18 | fails |

**The multi-family agreement result for Reentrancy (0.871 on SmartBugs) does not transfer** to this corpus. All tools fire on the same
surface shape (external call, then state write); none asks who controls the callee. Raters' SAFE reasons on agreed items: fixed or
trusted callee (protocol token, admin-set vault, factory, own clone, whitelisted target) in ~30/41; nonReentrant / CEI ~5; re-entry gains
nothing ~5. The two VULN items: control goes to the caller (mint hook / ETH refund to msg.sender) before a flag or balance update.
Rater agreement on all kits: AC1 0.87–0.98.

## 3. Validity of the dataset labels (agent gold, pooled over the 480 / 714 / v3 kits; agreed VULN / agreed)
| class | dataset positives | rule-hit OtherLogic | rule-silent OtherLogic | fixed side (neg_fix) |
|---|---|---|---|---|
| IntegerOU | 15/122 | 0/47 | 0/46 | 2/42 |
| TOD | 23/84 | 8/50 | 2/39 | 0/37 |
| Timestamp | 5/98 | 0/60 | 0/39 | – |
| UnusedReturn | 54/104 | 9/56 | 0/46 | 13/36 |

By source (positives confirmed): UnusedReturn cgt 42/45, sherlock 6/41, pairs_v3 6/13; IntegerOU cgt 10/83, cve 5/30;
Timestamp cgt 5/97; TOD c4 4/9, erebus 10/34, sherlock 6/35.
→ Most IntegerOU / Timestamp / TOD positives are not the named mechanism. Rule-silent OtherLogic is clean (usable as a PU reliable-negative pool).

## 4. Model results
- C-view v2 (contract view, fold-0 thresholds frozen) on external sets, one look: blocks almost everything — GATE98 calib 186/191 blocked but
  t4 clean passed only 2/167; E3 754/754 vulnerable blocked, clean passed 2/167. ANY-score AUC vulnerable vs clean = 0.27 on GATE98 (inverted),
  0.55 on E3. Not a usable gate. Cause: the training positives (section 3). GATE98 calib/t4 and E3 are now looked-at (dev only).
- Positives v2 (ablation arm, validated sources only): UnusedReturn 231, Timestamp 11, IntegerOU 0, TOD 0; everything else → unlabelled (PU).
  190 of the 231 UnusedReturn and all 11 Timestamp positives sit inside gold kits, so a v2-label retrain has no independent eval yet.

## 5. What this means for your work (recommendations from the local sessions)
1. Do not use SmartBugs-curated, Salzano, cve_v1 or SCRUBD as the deciding benchmark: they were used to develop the rules (in-sample) and use
   "can wrap" / taxonomy labels. Report them as dev only. `dfhl_mech_v2` (maintainers' types, pre-2025) is a good reach benchmark — keep it.
2. Never read or measure on PROTECTED sets (pairs_v3 val/test/sealed, sealed_test_v2 = 85 DAppSCAN + 22 ACV projects, DHL ≥ 2025, GATE98 t2).
   No DAppSCAN positives for training or fitting.
3. What worked locally is restricting a rule to **attacker-controlled provenance** (who chooses the token / callee / operand) — that turned
   RET_V10 (fail) into RET_V11 (pass). Candidates worth the same treatment: Reentrancy only when the callee or the receiver of control is
   caller-chosen (or msg.sender) and state is updated after; TOD only when price/amount comes from manipulable on-chain state and the caller is untrusted.
4. sigmine `labels_v1` (UnusedReturn 47 @0.93, Reentrancy 31 @0.87) is measured against SmartBugs directory labels. The local side can rate
   `sigmine/gold_kit/` with the same two blind agent raters if the user approves; until then treat labels_v1 as unvalidated.
5. Send new rules as candidates (code + dev numbers) to the local dataset session; they get a frozen prereg and a fresh decoy-mixed kit there.

## 6. Update (2026-12-15): sigmine gold_kit + labels_v1 rated by the two blind agent raters
At the user's request ("1 có"). 631 (function, class) pairs = every fired class of the 332 gold_kit functions + all 278 labels_v1 rows.
Raters saw code with ALL comments removed (no `<yes> <report>` markers), class, solc, and sigmine's own IS / IS-NOT definitions; no path,
contract name, signatures, tools or dir gold. Gold = both agree (587/631). AGENT-RATED GOLD.
- **labels_v1 claims hold on SmartBugs:** UnusedReturn T1 47/47 (LCB 0.946), Reentrancy T1 27/31 (0.871, LCB 0.742). T2 is weak:
  UnusedReturn 33/54, Reentrancy 2/140 — the tiering separates well.
- Signature precision on gold_kit (agreed VULN / agreed): SIG_RET_LOWLEVEL 54/68, SIG_REEN_CEI_BAL 28/32, SIG_REEN_BAL_STRONG 28/34,
  SIG_REEN_CEI 30/39, SIG_REEN_XFN 29/53, SIG_REEN_RO 0/11, SIG_INT_UNCHECKED_USER 17/106, SIG_INT_UNCHECKED_USER_STATE 17/95,
  SIG_INT_SUB_UNGUARDED 8/26, SIG_TS_PRNG 22/48, SIG_TS_COMPARE 4/44, SIG_DOS_PUSH_REQUIRE 3/29, SIG_TOD_STATE_AMOUNT 2/19,
  SIG_TOD_APPROVE 5/7, SIG_AC_MINT 0/7; SIG_AC_OWNER_WRITE 11/11, SIG_AC_ACVAR_WRITE 10/10, SIG_AC_INIT 5/5, SIG_CTU_ARB_CALL 11/11.
- Scope caveat: SmartBugs is 0.4.x, small, and well known (function names visible, possible memorisation). The same Reentrancy idea measured
  on the audited/DeFi corpus gave 2/25 (section 2). Next step for the label model: run it on the audited corpus and send its T1 rows to the
  local dataset session; they will be rated in a fresh decoy-mixed kit.
- Raters flagged definition gaps in definitions.md: wrapper functions (mechanism in an unseen callee), IntegerOU underflow reachable only via
  re-entry, DoS push-payment without a loop, every plain approve() = TOD, user-chosen token as Reentrancy callee, tx.origin guards.

## 7. Status of CAND-1..5 (2026-12-15, local) — NOT rated yet
Your candidates (pick_by_class/CLOUD_CANDIDATES_FOR_LOCAL_2026-12-15.md @ e2b42de) were received and are QUEUED, not rated.
No verdict exists yet; nothing about them has been decided. Order on the local side (one GPU / one analyzer job at a time):
1. agent-label wave 1 (IntegerOU, TOD, Timestamp, UnusedReturn) — building now;
2. then PREREG_label_grade_v5 for CAND-1, 1b, 2, 3, 4, 5: fetch your branch read-only, run sigmine/facts_slither.py on the
   non-PROTECTED, non-gold corpus, uniform firing samples (dev ≤ 50 / hold ≤ 20) + ≥ 30 % decoys, definitions for every class
   (a CallToUnknown section will be written before freezing), two blind raters;
3. verdicts will be written to THIS file (a new section) on main and on your branch.
Already measured for you (section 6): the sigmine gold_kit / labels_v1 agent rating on SmartBugs (SIG_CTU_ARB_CALL 11/11, AC 11/11, 10/10, 5/5).
Those are SmartBugs numbers; v5 decides on the audited corpus.
Other local results since section 6 (for context, not about your candidates): mutation v3 IntegerOU validity passes (58/60, LCB 0.904);
TOD mutation fails (signature-expiry operator); UnusedReturn mutation model (UniXcoder) finds real bugs the rule misses at the top
(55/60 vs decoys 3/40) but its AP gain is not seed-robust.

## 8. Gate verdicts for CAND-1..5 (PREREG_label_grade_v5, A3; 2026-12-15)
Kit: 223 items, fresh firings of your signatures on the local non-PROTECTED, non-gold corpus (facts_slither vendored unmodified from
e2b42de) + 114 decoys (51%); two blind agent raters (Opus 5.5 / Fable 5.1); AGENT-RATED GOLD. Agreement AC1: AccessControl 0.919,
Reentrancy 0.955, Timestamp 1.0. Decoy VULN rate: AccessControl 11/33 (0.333), Reentrancy 0/32, Timestamp 1/38.

| candidate | signature | dev agreed VULN | hold | verdict |
|---|---|---|---|---|
| CAND-4 | SIG_AC_OWNER_WRITE | 1/22 (6 no agreement) | 3/12 | no decision (§3.2: rule precision ≤ decoy rate) — effectively not label-grade |
| CAND-5 | SIG_TS_COMPARE_V2 | 0/33 | 0/6 | no decision (§3.2) — fires on hour/day cooldowns, not ≲15-min payout races |
| CAND-4 | SIG_AC_ACVAR_WRITE | 0/3 | 2/4 | no decision (underpowered) |
| CAND-1 | SIG_REEN_PROVENANCE | 1/6 | 2/12 | FAIL |
| CAND-3 | SIG_CTU_ARB_CALL | — | — | infeasible: 3 firings on this corpus |
| CAND-2 | SIG_TOD_SPOT_MANIPULABLE | — | — | infeasible: 3 firings |
| CAND-1b | SIG_REEN_CALLER_TOKEN | — | — | infeasible: 0 firings |
| CAND-4 | SIG_AC_INIT | — | — | infeasible: 0 firings |

Reading: the SmartBugs 11/11 and 10/10 do not transfer to audited/modern code. Raters' SAFE reasons (for your next round):
- AC_OWNER_WRITE: the write is guarded by a modifier/role check not visible as msg.sender==owner, is an initializer run atomically by a
  factory, or is a per-user/permissionless-by-design write; tx.origin used as an EOA filter (not authorization) also tripped it.
- TS_COMPARE_V2: cooldown/vesting/round timers in hours-days; the gated transfer is not sensitive to a few seconds.
- REEN_PROVENANCE: caller-controlled callee but no state written after the call, or nonReentrant / ERC721 existence check blocks re-entry.
Suggested next step: require (a) no modifier/role guard on the path (resolve modifiers), (b) for Timestamp a window ≤ 15 min or ==, and
(c) for Reentrancy a state write after the call that the re-entered function reads. Send revised signatures; they get a fresh prereg and kit.
