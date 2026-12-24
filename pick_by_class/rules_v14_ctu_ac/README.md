# rules_v14_ctu_ac: narrow CallToUnknown and AccessControl alerts (2026-12-22)

New files only. Flags `RULES_V14_CTU_AC`, `RULES_V15_AC`, `RULES_V16_AC`, `RULES_V17` and `RULES_V17_TRUST`, all **off by default**; nothing else in the repository imports this folder.
Every label below is an **AI judgement**, not a human one. This is not a 98 % certificate.

| file | what it does |
|---|---|
| `facts.py` | compiles the file (same front end as rule v13) and follows each value from its source to each sink, through modifiers, internal and library calls |
| `ctu_ac.py` | eight alert shapes; alerts only if anybody can pass every condition before and after the sink, otherwise abstains |
| `ac_more.py` | nine more AccessControl shapes taken from real incidents (v15), kept apart so that a weak one can be dropped alone |
| `ac_v16.py` | eight AccessControl shapes from functions that the signature research could run as a stranger (flag `RULES_V16_AC`, off) |
| `ac_v17.py` | recall: 11 new CTU / AC shapes and the older ones with fewer abstentions (flag `RULES_V17`, off); `TRUST_V17_CALLER_CONTRACT` has no class and its own flag `RULES_V17_TRUST` |
| `narrow.py` | only the six shapes with the best record (flag `RULES_CTU_AC_NARROW`, off); the other flags are unchanged |
| `exec_confirm.py` | separate check: a stranger calls the function in a local EVM and the claimed effect is looked for. NOT_SEEN proves nothing |
| `test_ctu_ac.py`, `test_ac_more.py`, `test_ac_v16.py`, `test_ac_v17.py`, `test_narrow.py`, `test_exec_confirm.py` | hand-written cases, and guarded controls for the EVM check |
| `flat.py` | joins a multi-file source into one text that solc accepts |
| `PREREG_round5.md` | protocols and results of rounds 5 to 7 |
| `RESULT_sample{1,2,3,4}_2026-12-22.jsonl`, `RESULT_round7_2026-12-23.jsonl` | every new alert with its verdicts; no source code |

## Result on contracts not opened before
smart-contract-sanctuary-ethereum @ 015d0105. Each sample is 60 random folders of `contracts/mainnet`, scanned after the rule was committed.
Only functions whose text was not alerted on earlier are counted.

| sample | rule | files scanned / compiled | new alerts | right | wrong | unclear | EVM confirmed |
|---|---|---|---|---|---|---|---|
| 1 | 4f6b2a8 | 72,217 / 45,183 | 171 | 157 | 8 | 6 | 138 |
| 2 | 6b5d332 | 69,712 / 43,738 | 136 | 125 | 11 | 0 | 98 |
| 3 | be6911e | 68,454 / 42,988 | 90 | 88 | 0 | 2 | 72 |

Right / wrong / unclear is Claude's own reading. Samples 1 and 2 were used to fix the rule, so they are development data now.

**Blind grading of sample 3.** Opus and Sonnet graded it separately, without seeing the rule, the EVM result or each other.
Both said VULN on **89 of 90** (AccessControl 70 / 70, CallToUnknown 19 / 20), in 71 near-duplicate clusters, 70 of them fully confirmed.
The last one (`AirEX.transferFrom`) was UNSURE for both, because the excerpt they were given lacked a parent function. It counts as not confirmed.

- One-sided 95 % lower bound: 94.8 % over alerts, **93.5 % over clusters**. A 98 % claim needs 200 clusters with no error or 313 with one.
- CallToUnknown alone has only 20 alerts in 11 clusters (lower bound 78 % over alerts).
- 96 decoys with answers from execution: 0 of 64 SAFE called VULN by either grader; one VULN decoy missed by both, for the same missing parent.
- 13 alerts that Claude had judged wrong in samples 1 and 2 were mixed in. Both graders called 9 SAFE. Both called `BETB.withdraw_bal` VULN, and three
  were split or UNSURE. So the graders can share a mistake that the decoys, which have visible guards, do not measure.
- `kit.py score` prints FAIL for this kit because those 13 known-wrong alerts are in its alert list. That line is not a result for the rule.

## Sample 4: v14 again, and the new shapes (ef6ddd3)
36 folders drawn at random from the 52 left, scanned after the commit: 40,390 files, 25,516 compiled. Same counting. The only change to v14 since
sample 3 is that it follows a last-statement helper that always reverts (the CoW case); on 717 files with earlier alerts nothing else changed.
"Confirmed" means that Opus and Sonnet, blind and separate, both said VULN.

| shape | what it says | new alerts | clusters | confirmed | EVM confirmed |
|---|---|---|---|---|---|
| all eight of v14 | | 43 | 40 | 41 | 38 |
| OPEN_SETTER | a setter without a caller check next to guarded setters | 19 | 19 | 19 | 19 |
| CALLBACK_CALLER | a flash-loan or swap callback that anybody can call | 13 | 11 | 13 | no check |
| CALLBACK_START | the lender is checked, not who started the loan | 5 | 5 | 5 | no check |
| LONE_SETTER | as OPEN_SETTER, but the guarded functions are not setters | 5 | 5 | 5 | 4 |
| OPEN_SEND | anybody sends the contract's own tokens | 3 | 3 | 3 | 2 |
| NFT_TAKE | anybody changes or clears the owner of an NFT | 2 | 2 | 2 | no check |
| OPEN_APPROVE | anybody makes the contract approve a spender | 1 | 1 | 1 | 1 |
| PULL_FROM | the caller spends the approval of a victim they name | 1 | 1 | 1 | no check |
| OPEN_FIXED_MINT | anybody mints a fixed amount | 3 | 2 | **0** | 3 |

- **v15 as frozen: 49 of 52.** OPEN_FIXED_MINT is now silent in `detect()`: both graders read it as a free token by design. Without it: 49 of 49 in 47
  clusters, lower bound 93.8 % over clusters. Dropping a weak shape was planned before the sample, but which one was chosen on this sample, so
  the 49 of 49 is somewhat flattering and needs a new sample to be quoted as a result.
- Four of the shapes have three alerts or fewer. Nothing can be said about their precision.
- v14: 41 of 43. `RewardsTracker.process` is wrong (a public payout loop whose helper checks `tx.origin`; Claude had read it as right).
  `Free19.assign` was UNSURE for both. Samples 3 and 4 together: 130 of 133, 111 clusters with 3 not confirmed, lower bound 93.2 %.
- Only 4 new CallToUnknown alerts, all confirmed. That class is still too small to judge.
- 115 decoys: 0 of 77 SAFE called VULN by either grader; 1 of 38 VULN missed by Sonnet. 69 SAFE answers come from execution, 8 callbacks from
  Claude's reading. Of five earlier alerts that Claude had judged wrong or doubtful, both graders called four SAFE and `updateBlockDelay` VULN.
- The graders agreed on all 100 alerts, so a second model added little here; a shared mistake would not show.
- On the development part of the real incidents, v15 fires on the vulnerable function of 10 more (Affine, Annex,
  AUR, DepUSDT / LevUSDC, EFLever, HPAY, MoonHacker, Prisma, UERII, USDTStakingContract28); UERII only through the shape that is now silent. The shapes were
  written from these incidents, so this is not a recall figure. Recall has to be measured on the held part.
  One sample 4 alert (`EFLeverVault.receiveFlashLoan`) is the same code family as one of them.
- Two held files were taken out of this sample by address before the scan. In the earlier bulk scans the rules did run over 14 held files, which
  was noticed only now. None gave an alert and none was read.

## Rounds 5 to 9: files that do not compile alone, five more chains
**The figures of samples 3 and 4 do not carry over to multi-file DeFi code.** `flat.py` joins a file into one compilable text; about 92 % of the 37 % that did
not compile now do. Protocols, early stops and details: `PREREG_round5.md`.

| round | rule | files | new alerts | outcome |
|---|---|---|---|---|
| 5 | 516f98d | 36,117 | 191 | stopped, about 12 wrong by Claude's reading; development data |
| 6 | dc5ee74 | 31,460 | 255 | stopped, about 40 wrong by Claude's reading, mostly OpenZeppelin 5 initializers; development data |
| 7 | c2ec03a | 63,761 | 252 | both graders VULN on **222 (88.1 %)**; CTU 26 / 26, AC 196 / 226. The kit calls the grading not valid, see the protocol |
| 8 | bdbf0f9 | 56,051 | 251 (v14 + v15) | both graders VULN on **239 (95.2 %, lower bound 92.4 %)**; CTU 34 / 34, AC 205 / 217. Grading valid |
| 8 | bdbf0f9 | same files | 29 (v16) | 25 (86.2 %, lower bound 71.2 %) |
| 9 | ebdfded | 32,588 (Fantom, Celo) | 122 clusters (v14 + v15) | both graders VULN on **118 (96.7 %, lower bound 92.7 %)**; CTU 10 / 11, AC 108 / 111. Grading valid. Whether 98 % is within reach: undecided by the rule set before the scan |
| 9 | ebdfded | same files | 10 clusters (v16) | 9 |
| 10 | 5e2101e, `narrow.py` | 35,068 (Polygon) | 100 units, one per contract name | both graders VULN on **96 (lower bound 91.1 %)**. **Fails** the pass mark set before the scan |
| 11 | c560b87, only what `ac_v17.py` adds | 40,000 (scanned before by the older rules) | 39 units, one per contract name | Opus: VULN on 35 of 39. Both graders answered for 23 units: VULN on 20. **Grading incomplete**: the other Sonnet batch was stopped by Anthropic's safeguards and not run again |
| 12 | c945850, only what `ac_v17.py` adds, fixed after round 11 | 130,000 (scanned before by the older rules) | 70 units, one per contract name | Both graders VULN on 61 (87.1 %, lower bound 78.6 %). **Fails** the 90 % line set before the scan. LOAN_STARTER (10 / 15) and ETH_BARE (7 / 9) are silent since |

**Round 9 is the figure for all shapes of the current code; round 10 is the figure for the narrow set.** Rounds 5 to 8 count alerts, round 9 counts clusters. Since round 8 `detect()` no longer reports CALLBACK_START (19 of 39 confirmed over three samples), which
also gives up four real incidents of the development part (Affine, Annex, EFLever, Prisma); `analyze()` still returns them.

## What it misses
Recall is low. On the real incidents collected in PR 22 (`real_attacks_v1`, development part, AI labels) the rule at be6911e caught
**5 of 39 AccessControl and 1 of 7 CallToUnknown**. The measurement was made in that work, not here. Shapes v14 has no alert for (v15 covers some):
flash-loan callbacks that do not check who started the loan, `transferFrom(anybody, this)`, open `approve` of any spender, open functions that move
the contract's own tokens, receiver hooks that do not check `msg.sender`, signature reuse, open setters of values that are not an auth address.

`ac_v17.py` (2026-12-23) was written against this. Of the 53 development victim contracts the shapes caught **24 instead of 12**, and **35 more** of the 183
functions that v14-v16 miss; since round 12 silenced two shapes, detect() gives **20** and **29**. Both sets were read while the shapes were written, so this is **not recall**; the held incidents were not opened. The new shapes
are rare: 42 clusters in 38,378 compiled files. The other 148 functions stay silent, mostly because the EVM effect is meant to be public (burnFrom with
an allowance, run-once initializers, free NFT mints, claims) or a condition is not understood.

## Known faults
- Wrong alert found in PR 22, CoW `simulateDelegatecallInternal` (always reverts after its delegatecall): fixed after sample 3.
- A `tx.origin` check inside a helper of a function that anybody may call by design (`RewardsTracker.process`) still gives an alert.
- A real incident (Shezmu) is skipped because its contract is called MockERC20.
- A call to another contract that is not `view` and only reverts is not seen as a guard.
- About 37 % of the files do not compile alone. They are not in the figures of samples 1 to 4; `flat.py` makes most of them compile.
- First-caller-wins initializers, open privileged setters without an auth variable, and pure multicall contracts are deliberate abstentions.
- The folders may overlap Zellic D3. Remove overlaps before using any row for training. D3 and `sealed_test_v2` were not opened.

## Folders read (development data from now on)
- first development: 0a 0b 17 18 26 29 30 37 3b 43 50 63 7b 7f 85 86 8c a5 a8 b8 be d5 da ed
- sample 1: 00 01 02 05 0e 10 13 15 1a 21 22 28 39 3c 3d 41 42 44 4b 4e 4f 52 59 62 6c 70 72 73 75 78 80 89 8a 8d 93 96 a1 aa b0 b1 b5 ba bf c2 c3 c4 c8 cc d0 dd e0 e2 e5 e8 ec f7 f9 fa fb fe
- sample 2: 03 04 06 11 14 19 1b 1f 20 2b 2e 32 36 38 3a 47 48 53 57 58 5b 5f 65 67 69 6a 6d 6e 6f 7d 84 87 92 97 99 9c 9d a0 a2 a6 ad b2 b4 b6 bb bc c0 c1 c5 c6 c9 d3 de e1 e3 e6 e9 f2 f5 fc
- sample 3: 07 08 09 0c 0d 0f 12 1c 1d 24 25 2a 2c 2f 34 35 45 46 51 56 5c 5d 5e 60 61 66 6b 74 7a 81 8b 8e 91 94 95 98 9a 9e a3 a4 a9 b3 bd c7 ca cb cd cf d2 d4 d7 d8 db dc ea ee f1 f6 fd ff
- sample 4: 16 23 27 31 33 3e 3f 40 49 4c 4d 54 55 64 71 76 77 7c 7e 88 8f 9b 9f a7 ab ac b7 ce d1 d6 d9 e4 e7 eb f0 f3
- not opened for these two classes: 1e 2d 4a 5a 68 79 82 83 90 ae af b9 df ef f4 f8

## Run
```
pip install pyrevm eth-abi "eth-hash[pycryptodome]"                 # only for exec_confirm.py
SOLC_DIR=~/.solcx python3 -I pick_by_class/rules_v14_ctu_ac/test_ctu_ac.py
SOLC_DIR=~/.solcx python3 -I pick_by_class/rules_v14_ctu_ac/test_ac_more.py
SOLC_DIR=~/.solcx python3 -I pick_by_class/rules_v14_ctu_ac/test_exec_confirm.py
```
