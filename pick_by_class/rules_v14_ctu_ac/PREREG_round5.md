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
