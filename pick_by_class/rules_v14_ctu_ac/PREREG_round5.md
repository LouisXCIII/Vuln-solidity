# Round 5, written 2026-12-22 before any alert of it was read

Seen so far: only counts per shape of the first 25,729 scanned files. No function, contract name or verdict.

- **Rules**: `ctu_ac.py`, `ac_more.detect()` (so without OPEN_FIXED_MINT) and `facts.py` as at 516f98d. `flat.py` (27ef548) only prepares the text.
- **Pool A**: the 93,341 files of the 216 folders of samples 1 to 4 that `facts.load` could not compile, so that no rule here ever alerted on
  them. The folders are not new, the files are unread. Order: `random.Random(77)`.
- **Pool B**: smart-contract-sanctuary-optimism @ 0fdedeb, all of mainnet, and -arbitrum @ 465b149, mainnet 00-7f: 37,997 distinct files.
  Order: `random.Random(78)`. Not opened: arbitrum 80-ff, avalanche, and the 16 Ethereum folders.
- Files of incidents held in PR 22 are removed by address and by equal text before the scan.
- **Counted**: alerts whose function text was not alerted on before (same shape), one per text. Clusters: 4-gram Jaccard >= 0.5 within a shape;
  a cluster that contains an older alert is not counted for the bound.
- **Judged by** Opus and Sonnet, blind, one at a time, with decoys that have known answers. Confirmed = both say VULN. Disagreement, SAFE and UNSURE
  count as not confirmed. Claude reads every alert too, before the grades, and reports both. No alert is removed after grading.
- **Reported**: A and B apart and together, per class, per shape, clusters, one-sided 95 % lower bound. The 98 % line of the project (200 clusters
  with 0, 313 with 1, 500 with 3 not confirmed) is checked in the order A then B, and is at best "98 % by AI grading" for these two classes.
- If more than 320 new alerts appear, the first 320 in that order are graded, plus every CallToUnknown alert (reported apart).

## Stopped early, 2026-12-22, before any grading
After 36,117 files of pool A (191 new alerts) Claude read all of them and judged about 12 wrong, so the 98 % line could no longer be met whatever
the graders said (at most 3 in 500). No grader was asked. Pool A up to that point is development data. The other 57,224 files of pool A and all of
pool B had not been scanned.

# Round 6, written before its scan
- **Rules**: the commit that adds this section (`ctu_ac.py`, `ac_more.detect()`, `facts.py`, `flat.py`).
- **Files**: all 37,997 of pool B, then the first 30,000 of the unscanned part of pool A, each in its recorded order. The last 27,224 stay unscanned.
- Counting, clusters, graders, decoys and reporting as in round 5, with no cap: every new alert is graded, by Opus and Sonnet, both blind. Decoys
  include twins: the same function with a real check hidden in a helper, or with a check that checks nothing; truth from execution.
- Files whose alerts Claude judges wrong before the grades are still sent to the graders and still count.

## Round 6 stopped early, 2026-12-22, before any grading
31,460 of the 67,997 files had been scanned. Claude read the 255 new alerts of the first 28,611 compiled files and judged about 40 wrong. About 25 are one
fault: the `initializer` of OpenZeppelin 5 keeps its flag behind a storage pointer named `$` that is set in assembly, and a word boundary in a regular
expression of `facts.py` does not match before `$`, so the check looked open. No grader was asked. The scanned files are development data.

# Round 7, written before its scan
- **Rules**: the commit that adds this section. Fixed after round 6: that regular expression; `_initialized < n`; a lock that must already be ON
  (`onlyDuringSwap`); a selector compared with a constant; both branches revert; a permit over a hash of the order; callbacks that only approve the
  fixed lender, only delegate to a stored address, or check a stored hash; sends after an assembly call; test and Echidna contracts.
- **Files**: the 36,537 files of round 6 that were not scanned, then the last 27,224 of pool A, so nothing of pool A or B stays unread. Unopened after
  this: arbitrum 80-ff, avalanche, the 16 Ethereum folders.
- Counting, clusters, graders, decoys and reporting as in round 6. Alerts are new against every earlier alert, rounds 5 and 6 included.
- Futility stop as before: if Claude's own reading finds more wrong alerts than the 98 % line allows, that is written down. The alerts are graded
  all the same this time, so that the round ends with a measured number.

## Round 7, result (c2ec03a, graded 2026-12-23)
63,761 files, 58,389 compiled, 252 new alerts, 233 clusters (196 of them without an older alert). Per alert: `RESULT_round7_2026-12-23.jsonl`.

- **The kit calls this grading NOT VALID**: Opus said VULN on 10 and Sonnet on 11 of the 115 SAFE decoys (limit: upper bound 10 %, here 13.3 %). Every
  one of those is among the 12 decoys that are initializers with an `initializer` / `reinitializer` modifier. On the other 103 SAFE decoys, with 43
  hard twins, neither made a mistake; on 62 VULN decoys there was one UNSURE. The cause is a gap between two texts: PREREG_agent_labels line 325 calls
  an initializer VULN when it has no modifier or flag, the DEFINITIONS.md that the graders read only says "an initialize() anyone can call". The
  decoys are not dropped after the fact, so the figures below are indicative and are not a certificate.
- Both graders VULN: **222 of 252 (88.1 %, lower bound 84.2 %)**. CallToUnknown 26 of 26 (lower bound 89.1 %, 17 new clusters), AccessControl
  196 of 226 (86.7 %). v14 shapes 94 of 101, v15 shapes 128 of 151. Pool A 190 of 214, pool B 32 of 38.
- CALLBACK_START 10 of 26. Without it 212 of 226 (93.8 %), chosen after seeing the grades.
- Claude's reading before the grades (232 right, 11 wrong, 9 unclear) was too kind: 19 alerts read as right were not confirmed, 11 of them V3
  flash callbacks. The V3 interface says the pool calls back `msg.sender` of `flash`, so nobody can start a loan for another contract
  and a checked pool is enough. The graders knew that, Claude did not. The counts "Claude judged n wrong" of rounds 5 and 6 are therefore too low
  for this shape, and in round 6 the OpenZeppelin 5 initializers may count as VULN under the graders' reading.
- 13 of 16 grader batches were complete when a usage limit stopped them; the three missing ones were graded again from the start.

Fixed after round 7, NOT measured: V3 flash callbacks with a checked pool, data handed to the user's agent or to an open function, a check written as
`a ? ok = true : ok = false`, an empty `returns (bool) {}` check, vote thresholds, construction-only code, DSProxy-only code, `tx.origin` compared
with a contract, transfer from an address to itself. On the 252 alerts this silences 26 of the 30 that were not confirmed and 2 of the 222 confirmed.
That is development data now and says nothing about precision on new contracts.

# Round 8, written 2026-12-23 before its scan
- **Rules**: the commit that adds this section: `ctu_ac.py`, `ac_more.detect()`, the new `ac_v16.py` (8 shapes, from 241 development functions that v14 and
  v15 missed and that a stranger could run in the EVM; 59 of the 241 now give an alert), `facts.py`, `flat.py`.
- **Files**: smart-contract-sanctuary-arbitrum @ 465b149 mainnet 80-ff, then -avalanche @ ede8e9c mainnet, 56,051 files (25,565 and 30,486). Removed:
  held incidents of PR 22 by address or equal text, and texts equal to an Arbitrum or Optimism file scanned before. Order: `random.Random(80)` and
  `random.Random(81)`. No alert, function or contract of these files has been seen. The 16 Ethereum folders stay closed.
- **Counted** as before: one alert per function text and shape, new against every earlier alert; clusters 4-gram Jaccard >= 0.5 within a shape.
- **Two results, never pooled after the fact**: (1) v14 + v15 as `detect()` gives them, CallToUnknown and AccessControl also apart; (2) v16.
- **Graded** by Opus and Sonnet, blind, one at a time: the first 320 new v14 / v15 alerts in list order, every CallToUnknown alert after them (reported
  apart), and every v16 alert. Confirmed = both say VULN. Every alert that is graded is reported.
- `DEFINITIONS.md` of the kit now states rule A23.3 in full (an initializer with a run-once guard is SAFE); the graders of round 7 had a short form.
- **Decoys**: the 92 twins, the 12 run-once initializers again, and others with answers from execution. The kit's own validity limit decides; no decoy
  is dropped after grading.
- Claude reads every alert first and records right / wrong / unclear before the grades. The round is graded whatever that reading says.
- OLD_CTOR needs Solidity < 0.5 and will hardly occur in these files; it is then not measured.

## Result of round 8 (rules at bdbf0f9)
56,051 files, 53,716 compiled, 280 new alerts in 244 clusters. No cap was reached, so every alert was graded.

| | alerts | both graders VULN | lower bound (alerts, 95 % one-sided) |
|---|---|---|---|
| v14 + v15, as frozen | 251 | **239 (95.2 %)** | 92.4 % |
| of which CallToUnknown | 34 | 34 | 91.6 % |
| of which AccessControl | 217 | 205 (94.5 %) | |
| v16 (new shapes) | 29 | 25 (86.2 %) | 71.2 % |

- **The grading is valid by the kit's own limit**: on 177 decoys Opus made no mistake, Sonnet called 1 of 115 SAFE decoys VULN; no shared miss
  (upper bound 2.6 %). The 12 run-once initializers that both graders missed in round 7 were all right with the full rule text. The graders agreed on 269
  of 280. All of this is AI judgement; no person has checked it.
- **98 % is not shown.** The kit's sequential test fails (4 clusters not confirmed by alert 48).
- Claude's reading before the grades: 247 right, 27 unclear, 6 wrong. Of the 247 it called right, 5 were not confirmed.
- Not confirmed, v14 / v15: CALLBACK_START 4 of 8, one each of OPEN_APPROVE, OPEN_SEND, CALLBACK_CALLER, OPEN_MINT, and two each of AUTH_WRITE and
  TX_ORIGIN. v16: three times a public function that writes a fixed value into something that is not the owner, and one capped free mint.
- Alerts are clustered: 57 OPEN_SETTER alerts, for example, include several setters of one contract. The 251 come from 162 contract
  names, 12 of them with an alert that was not confirmed. OLD_CTOR had one alert and is not measured.
- Changed after the result, **not measured**: CALLBACK_START is no longer reported by `detect()` (19 of 39 over sample 4 and rounds 7 and 8);
  OWNER_CLEAR needs an owner-like name; TX_ORIGIN skips run-once initializers. On these 280 alerts that silences 8 of the 16 not
  confirmed and 4 confirmed ones. The price in recall: four real incidents of the development part (Affine, Annex, EFLever,
  Prisma) are no longer reported.
- Arbitrum 80-ff and Avalanche are development data now.

# Round 9, written 2026-12-23 before its scan
- **Question**: is 98 % within reach of the current rules? This is a check of size, not a certification.
- **Rules**: ebdfded, unchanged by this commit: v14 + v15 as `detect()` gives them (without OPEN_FIXED_MINT and CALLBACK_START), and v16 apart.
- **Files**: smart-contract-sanctuary-fantom @ 0d6afff and -celo @ 64b7880, mainnet: 31,197 and 1,391 files after removing 1 held file of PR 22 and 6,825
  texts equal to a file scanned before (Arbitrum, Optimism, Avalanche). Order: `random.Random(90)` and `random.Random(91)`, Fantom first. No alert,
  function or contract of these files has been seen. Tron (another virtual machine) and the 16 Ethereum folders stay closed.
- **Graded**: one alert per cluster, the first in list order, and only clusters without an earlier alert (4-gram Jaccard >= 0.5 within a shape). The
  first 150 such clusters of v14 + v15, and every v16 cluster. Several setters of one contract still count one by one, as before.
- **Decoys**: 65 SAFE and 32 VULN drawn with seed 2309 from the set of round 8, always with the 12 run-once initializers. Fewer than before, to save usage;
  still above the kit's own minimum. Same graders, same definitions, confirmed = both say VULN.
- **Answer for v14 + v15**, k of n clusters not confirmed: *out of reach* if P(X >= k | n, 2 %) < 5 %; *within reach* if P(X <= k | n, 5 %) < 10 %; else
  *undecided*. For n = 150 that is k >= 7 and k <= 3. v16 gets its count and lower bound only.
- Claude reads every graded alert first and records right / wrong / unclear.

## Result of round 9 (rules at ebdfded)
32,588 files, 31,635 compiled, 167 new alerts, 132 clusters without an earlier alert, all graded (122 of v14 + v15, 10 of v16; the cap of 150 was not reached).

| | clusters | both graders VULN | lower bound (95 % one-sided) |
|---|---|---|---|
| v14 + v15 | 122 | **118 (96.7 %)** | 92.7 % |
| of which CallToUnknown | 11 | 10 | 63.6 % |
| of which AccessControl | 111 | 108 | |
| v16 | 10 | 9 | 60.6 % |

- **Answer by the rule written before the scan: undecided.** With n = 122, *out of reach* needed 6 or more and *within reach* 2 or fewer; there were 4. 4 or
  more happens in 23 % of samples if the true value is 98 %, and 4 or fewer in 26 % if it is 95 %.
- The grading is valid: no mistake by either grader on 65 SAFE and 32 VULN decoys (upper bound of the shared miss rate 4.5 %). The graders agreed on 129
  of 132. AI judgement only.
- Not confirmed: `ReaperStrategyGranary.executeOperation` (SAFE: a status flag is only set during its own loan), `SolidlyAdapter.swap` (UNSURE / SAFE:
  a pass-through adapter), `Land.delegateCall` and `SpiralsStaking.initialize` (not SAFE for either grader: code is missing from the item, or the
  answer depends on another contract). v16: a free mint with a cap per call.
- Claude's reading before the grades: 119 right, 11 unclear, 2 wrong. Of the 119, 2 were not confirmed.
- No rule was changed after this result, so the figures hold for the current code. Fantom and Celo are development data now.

# Round 10, the narrow set, written 2026-12-23 before any of its files was opened
- **Rules**: `narrow.py` of the commit that adds this section, flag `RULES_CTU_AC_NARROW`, off by default. Six shapes: OPEN_SETTER, LONE_SETTER,
  BURN_OTHERS, SPEND_APPROVAL, ETH_OUT, ARB_CALL. All other shapes stay available behind the flags they had.
- **How they were chosen**: at least 10 alerts and at least 98 % confirmed over samples 3, 4 and rounds 8, 9 (round 7 is left out, its grading was not
  valid). Confirmed / alerts: OPEN_SETTER 114 / 114, LONE_SETTER 17 / 17, BURN_OTHERS 30 / 30, SPEND_APPROVAL 26 / 26, ETH_OUT 11 / 11, ARB_CALL 55 / 56.
  Next in line and left out: OPEN_MINT 38 / 39, TX_ORIGIN 71 / 74, OPEN_APPROVE 17 / 18, CALLBACK_CALLER 32 / 34, OPEN_SEND 41 / 43, AUTH_WRITE
  67 / 71. The choice was made on these numbers, so they are no evidence for the set. **Only this round counts.** In round 7 OPEN_SETTER had 53 of 58; the
  kinds that failed there were fixed in 478bf9e.
- **Files**: smart-contract-sanctuary-polygon @ 5e5bbae mainnet folders 00-af (`random.Random(100)`), then -bsc @ 74cf9ca mainnet 00-2f (`random.Random(101)`);
  held incidents and texts equal to a file scanned before are removed first. Polygon b0-ff and BSC 30-ff stay closed, as the Timestamp / Reentrancy
  rules still need them; the 16 Ethereum folders too. Files are scanned in this order and scanning may stop once 313 units are there.
- **Unit**: the first alert in list order of a cluster that has no earlier alert, and only one per contract name, so that ten setters of one contract
  count once. This is stricter than round 9.
- **Pass mark** (the lines of the grading kit): the first 200 units, none not confirmed: **pass**. Exactly one: grade 113 more, and pass if none of those
  fails. Two or more at any point: **fail**, stop. If the files give fewer than 200 units, no pass is possible and the exact bound is reported.
  A set that is really right 99.5 % of the time passes in 58 % of cases, at 99.8 % in 88 %, at 98 % in 3 %.
- **Grading** as round 9: Opus and Sonnet, blind; confirmed = both VULN; UNSURE counts against; 65 SAFE and 32 VULN decoys (seed 2310) in the first
  look. Claude reads first and records its view. A grade is never overruled.
- "Pass" would mean 98 % by AI graders for these six shapes on this kind of file. It is not a human check and not the final holdout.

What the narrow set gives up (development data, counted before this round): of 53 victim contracts of real AccessControl / CallToUnknown incidents all shapes
together catch 12 (without the two silent shapes) and the narrow set 5 (AUR, BMIZapper, HPAY, NUM, YodlRouter). Of the 241 missed functions of the signature
research all shapes catch 58 and the narrow set 13.

Staging of round 10, added 2026-12-23 after Claude had read 69 units and before any grade: the first 200 units are graded in two parts, units 1-100 with all
decoys, then 101-200. If units 1-100 already hold two or more not confirmed, the round has failed by the line above and stops there. This saves usage
and cannot turn a fail into a pass. Reason: Claude's reading finds two or three doubtful units among the first 69.

## Result of round 10 (narrow set, rules at 5e2101e): **fail**
The first 35,068 Polygon files of the list (33,705 compiled) gave 102 units; the first 100 were graded and grading stopped there, as four were not confirmed.

| | units | both graders VULN | lower bound (95 % one-sided) |
|---|---|---|---|
| narrow set | 100 | **96 (96.0 %)** | 91.1 % |
| of which CallToUnknown (ARB_CALL) | 10 | 10 | 74.1 % |
| of which AccessControl | 90 | 86 (95.6 %) | 90.1 % |

- By shape: OPEN_SETTER 41 / 42, LONE_SETTER 19 / 19, ARB_CALL 10 / 10, ETH_OUT 7 / 7, BURN_OTHERS 10 / 12, SPEND_APPROVAL 9 / 10.
- Narrowing did not raise precision measurably: 96 of 100 here, 118 of 122 for all v14 + v15 shapes in round 9. The perfect records behind the choice were
  partly luck. Picking the best shapes of this round would repeat the same mistake.
- Not confirmed: `checkAndBurnExpiredTokens` (anybody may burn expired tokens, by design), `transferAssetToVault` (only works by delegatecall), a demo
  string setter (graders split), `BuddhaICO.transferFrom` (one grader UNSURE, the parent body is not in the item). Four different causes.
- The grading is valid: 0 of 65 SAFE decoys missed by both, one by Sonnet alone, 0 of 32 VULN missed. The graders agreed on 98 of 100.
- Claude's reading: 92 right, 5 unclear, 3 wrong. One of the three (`Loot.withDraw`) was called VULN by both graders; it counts as confirmed.
- No rule was changed after this result. The scan was stopped after about 36,000 files. The BSC part was not scanned; the rest of the Polygon list neither.

# Round 11 (2026-12-23): the new shapes of ac_v17.py only (written before the scan and before any grade)
louis asked for more recall and more rules. `ac_v17.py` (flag `RULES_V17`, off) was written from the 183 functions that v14-v16 miss and from the
development part of the real attacks, then corrected on about 8,800 files. This round asks one thing: are the NEW alerts as precise as the older shapes?
- **Files**: files that earlier rounds scanned (Ethereum single files, Arbitrum, Avalanche, Fantom, Celo), without the development files of this version,
  the files of the 241 functions and the held incidents; `random.Random(170)`, the first 40,000. They are not unread: the older rules ran over them and
  some of their alerts were read. No alert of the new shapes on them was read. What the older shapes report is not counted here.
- **Unit**: one alert per cluster (4-gram Jaccard 0.5 within a shape) and one per contract name.
- **Grading**: Opus and Sonnet, blind, same kit, definitions and decoys as round 10 (65 SAFE, 32 VULN); confirmed = both VULN. Every unit is graded, up to 100.
- **Use**: no pass mark for 98 %, the sample is too small. A shape with two or more units not confirmed and under 80 % confirmed becomes silent in detect().
- `ACC_V17_LOAN_STARTER` was cut to size on 26 graded alerts (15 of 17 confirmed kept, 2 of 9 others kept), so only this round says anything about it.
- `TRUST_V17_CALLER_CONTRACT` has no class (louis's decision), so it is not graded, only counted.

## Result of round 11 (v17 shapes at c560b87)
The 40,000 files (38,378 compiled) gave 76 alerts in 42 clusters, 39 units after one per contract name. The shape without a class gave 7 alerts in 6 contracts.

| | units | VULN | lower bound (95 % one-sided) |
|---|---|---|---|
| Opus alone | 39 | 35 (89.7 %) | 78.0 % |
| both graders answered | 23 | 20 both VULN (87.0 %) | 69.6 % |

- **The grading is incomplete.** The second Sonnet batch (16 units, 50 decoys) was stopped by Anthropic's safeguards. It was not sent again or reworded. Those 16
  units have one grader only: Opus says VULN on 15 and SAFE on 1. By the protocol (both VULN) they are not confirmed: 20 of 39.
- Decoys: Opus 97 of 97 right, Sonnet 47 of 47 in the batch it finished.
- Not VULN: `autoUnlock` (releases after a date), `burnInactiveContract` (burn open to all by design), `_refreshPool` (only the factory changes anything), a
  run-once `initialize`. These are the same four that Claude had marked wrong before the grades; Claude had marked 8 more unclear.
- No shape meets the line for silencing. By shape, Opus VULN / units: PULL_UNPAID 4 / 4, LOAN_STARTER 4 / 4, HELPER 7 / 8, SPEND_CALL 2 / 2, ETH_BARE 2 / 2, CTOR_OWNER
  2 / 3, KILL_BARE 1 / 1, STORED_LEDGER 1 / 1, WIDE 12 / 14 (AC 10 / 12, CTU 2 / 2). DATA_CALL, ENCODED_PULL, RECEIVER and SET_TARGET gave no alert, so nothing is known about them.
- **After the result** the four causes were fixed (dates, run-once checks, a value that depends on the caller). On the files with alerts this removed 8 alerts,
  the four and their copies, and added none. The fixed version is not measured. These files are development data for v17 now.

# Round 12 (2026-12-23): the fixed v17 shapes, frozen at c945850 (written before the scan)
- **Rules**: `ac_v17.py` and everything it imports as in c945850. No change until the result is written. The four misses of round 11 were fixed before the freeze.
- **Files**: lines 40,001 to 170,000 of the list of round 11 (`random.Random(170)`), in order. The older rules scanned them before and some of their alerts were
  read; no v17 alert on them was. The 16 reserved Ethereum folders and the held incidents are not in the list (checked). Scanning may stop at 100 units.
- **Unit**: one alert per cluster (Jaccard 0.5 within a shape) and one per contract name, and the cluster must have no member among the v17 alerts on the
  development files, round 11 included. The first 100 units in list order are graded; if there are fewer, all of them.
- **Grading**: Opus and Sonnet, blind, decoys 65 SAFE and 32 VULN as before, batches of about 70 items. Confirmed = both VULN; UNSURE counts against.
- **Stopped batches**: a batch that the safeguards stop is left stopped, not reworded and not sent again. Its units are "not graded" and reported apart.
- **Pass mark**: over the units that both graders answered, the one-sided 95 % lower bound is at least 90 % (for 100 units: at most 4 not confirmed), and at
  least 80 % of the units were answered by both. Otherwise fail. If more than 20 % are missing: no verdict, only the counts.
  90 % is the floor that the pooled plan proposes for a class before it may alert. **A pass is not 98 %.** A set right 98 % of the time passes in 95 % of cases,
  at 95 % in 44 %, at 90 % in 2 %.
- A shape with two or more units not confirmed and under 80 % confirmed becomes silent in detect(), pass or fail.

## Result of round 12: fail
130,000 files, 124,705 compiled, 217 alerts in 99 clusters. 22 clusters were in the development files, 7 more shared a contract name, so 70 units; all were graded
by both graders and no batch was stopped. The shape without a class gave 24 alerts in 17 contracts (not graded).

- **61 of 70 confirmed (87.1 %), lower bound 78.6 %.** The pass mark was a lower bound of 90 %. AI judgements, not human.
- Opus alone 65 of 70, Sonnet alone 62 of 70. Claude's own reading before the grades: 60 VULN, 5 SAFE, 5 unclear. Decoys: both graders 97 of 97.
- Confirmed / units: LOAN_STARTER 10 / 15, ETH_BARE 7 / 9, HELPER 6 / 7, STORED_LEDGER 6 / 7, WIDE 16 / 16 (AC 11, CTU 5), PULL_UNPAID 3 / 3, CTOR_OWNER 2 / 2,
  RECEIVER 2 / 2, SPEND_CALL 2 / 2, KILL_BARE 1 / 1, ENCODED_PULL 1 / 1. DATA_CALL and SET_TARGET gave no alert.
- By the line written before the scan, **LOAN_STARTER and ETH_BARE become silent in detect()** (`WEAK`); findings() still reports them.
- The nine: five loan callbacks where the harm depends on another contract or on what the contract keeps; two withdrawals that anybody can force but that pay the
  owner of the balance; a `burn` whose fault is the bookkeeping, not the caller; a zap adapter that holds nothing between calls.
- Five confirmed alerts deserve doubt: Claude had read PunksProxy, EtherShib and ArcxLiquidations as SAFE; Pipeline and JamSettlement are open by design. They count as confirmed.
- The shapes that stay gave 44 of 46 here. This was selected after the result, so it is **not** a measurement; the lower bound would be 86.9 % even at face value.
- Price of the two silent shapes on development data: 20 of the 53 victim contracts instead of 24, and 29 of the 183 missed functions instead of 35.
