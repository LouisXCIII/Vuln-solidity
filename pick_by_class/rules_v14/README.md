# rules_v14: narrow alerts for Timestamp and Reentrancy (2026-12-22)

Research rule by Claude, off by default (`RULES_V14_TR=0`), not wired into the analyzer. v10 to v13 are unchanged.

| file | what it does |
|---|---|
| `time_reen_typed.py` | the rule: walks each entry function on solc's typed AST, through modifiers, internal and library calls |
| `reen_exec.py` | runs one alerted Reentrancy function: does a second entry at the moment of the call pass the same checks? |
| `RESULT_fresh_2026-12-22.jsonl` | every graded alert: file, function, both graders' verdicts and reasons, EVM verdict; no source |
| `RESULT_round2_2026-12-22.jsonl`, `PREREG_round2.md`, `measure/` | round 2: every graded alert, the protocol, the scripts as they were run (paths of the cloud machine) |
| `incident_split.json` | DeFiHackLabs incidents: 12 + 12 read (development), 44 held back unread for the next recall test |
| `PREREG_round3.md`, `RESULT_round3_2026-12-22.jsonl` | round 3: the protocol and every sampled alert with the verdicts it got |
| `PREREG_round4.md`, `RESULT_round4_2026-12-22.jsonl` | round 4: the same for the corrected rule |
| `test_time_reen_typed.py` | 68 hand-written functions (27 that must alert, 41 that must not) |

## The shapes
- `TIME_V14_RANDOM_PAYOUT`: a hash over `block.timestamp` is reduced with `%`, and the result decides who is paid, how much, which token is
  minted, or whether the payment happens. Not: hashes used as ids, `timestamp % 1 days`, functions only the owner can call.
- `REEN_V14_VALUE` / `REEN_V14_HOOK`: control goes to the caller (a call with value, or the ERC721 / ERC1155 receiver hook of a safe mint)
  after a check on storage slot L and before the write to L that would make the check fail. Not: any lock, a second check that already
  fails, `tx.origin == msg.sender`, owner or role only, ERC721A's own re-entry check, `balance -= x` under checked arithmetic (the outer
  subtraction reverts), an id taken from a counter that is still old (the same id cannot be minted twice), refunds, cooldowns, a
  slot checked again after the call, honeypots that log to an outside contract.
- `REEN_V14_LIMIT` (new): the same as HOOK, but the second entry only passes a limit per address, which more addresses would pass too. Kept apart so that it can be
  counted or switched off alone. HypeBears and CreatureToadz (real attacks) show that this kind is exploited, so it is not silenced.
- `REEN_V14_TARGET` (new): a contract chosen by the caller (a parameter, or a slot anybody can fill) is called while the slot that another payment of the same
  function comes from is not cleared yet. SpankChain. Not: listed or approved targets, purchases the caller pays for, amounts read again after the call.
- `REEN_V14_WINDOW` (new): the contract compares its own balance before and after a call to the caller's contract. Either a deposit made inside the call also repays
  the loan (DFX), or the difference is credited twice. Not: when both functions share a lock, a version counter is compared, or the money is paid out again.

## Fixed before the test sample was opened
- Development data: smart-contract-sanctuary-ethereum @ 015d010, `contracts/mainnet` folders 00 to 2f. Every Reentrancy alert there and about
  120 Timestamp alerts were read while the rule was written.
- Test data: folders 30 to af, functions whose text does not occur in the development folders. Not opened before this commit.
- Alerts are grouped in near-duplicate clusters (4-gram Jaccard >= 0.5 on the function text). One alert per cluster, in random order (seed
  20261222), at most 150 per class.
- Two blind graders on different models (louis chose AI graders on 2026-12-22), definitions of `human_gold_v1/build_kit.DEF` with A23. An
  alert is right only if both say VULN. SAFE, UNSURE and disagreement all count as wrong. Decoys with known answers are mixed in.
- Reported: right / total, one-sided 95 % lower bound (Clopper-Pearson), and every alert that was not confirmed.
- The rule is not changed after the test data is opened. Any later version needs new data.

## Round 1 (rule as of 7d30a95)
169,836 test files; 6,102 held a new candidate function; 5,683 of them compiled. 378 Timestamp and 126 Reentrancy alerts on unique functions,
301 and 104 new clusters.

| class | v10 on real contracts | v14, right / graded | lower bound |
|---|---|---|---|
| Timestamp | 19 / 24 (79 %) | 147 / 150 (98.0 %) | 94.9 % |
| Reentrancy | 8 / 22 (36 %) | 101 / 104 (97.1 %) | 92.7 % |

The v10 numbers come from other samples and other graders, so the columns are not a controlled comparison. **This is precision by AI grading
(Opus and Sonnet), not a 98 % certificate**: neither lower bound reaches 98 %.

Not confirmed: `a059`, `a075` (the random branch cannot be reached from that function), `a201` (the later write makes the check easier to pass),
`a243` (the re-entered mint asks for the same id) are rule errors. `a067`: one grader wanted a helper that was not shown. `a237`: Sonnet
answered about the timestamp on a Reentrancy item. Both still count as wrong.

### What went wrong in the grading, and what was done
- Round 1 broke the kit's own validity rule (more than 10 % of VULN decoys missed), and gave Timestamp 121 / 150. The page shown to graders had
  been cut at 4,500 characters, which removed the function that hashes the timestamp; both graders correctly answered UNSURE.
- All 27 Timestamp alerts whose hash was not on the page (a text test, independent of the verdict) were shown again in full to fresh graders,
  with 24 decoys. All 27 were confirmed. Round 2 is small: 1 of its 4 VULN decoys was missed by one grader, so by the kit's rule it is a
  trial, not a valid grading of its own.
- Six SAFE decoys of the kind "all writes before the call" were wrong: the call sits in a loop, so the next pass writes after it. The graders
  saw this. On the other 72 SAFE decoys neither grader said VULN once.

### EVM check of the 104 Reentrancy alerts
STALE 95 (the second entry passes the same checks and both runs finish), BLOCKED 4, INCONCLUSIVE 3, FRESH 1, not compiled 1. Branches were
forced where storage is empty, so STALE does not show that the state occurs on chain; it also said STALE on `a201` and `a243`. It is
supporting evidence, not a judge.

## Changed after the result (measured in round 2)
The four rule errors are fixed: a slot that only has to be above zero and grows, an id counter that moves only in a side branch before the
call, a branch on a slot this call has just set. On the graded sample this drops those four alerts and one confirmed one. These are
development numbers. 

## Round 2: the corrected rule (f0e4aae) on contracts nobody here had opened
Protocol fixed first: `PREREG_round2.md`. Ethereum folders b0 to df plus BSC folders 00 to 1f: 109,915 files, 3,073 with a new candidate function, 2,901
compiled. 206 new Timestamp clusters (200 graded) and 47 new Reentrancy clusters (all graded). Every item was shown in full from the start and graded once.

| class | right / graded | lower bound (95 %, one-sided) |
|---|---|---|
| Timestamp | 195 / 200 (97.5 %) | 94.8 % |
| Reentrancy | 45 / 47 (95.7 %) | 87.2 % |

**98 % is not reached, neither as a point value nor as a bound.** This is the figure to quote; the 98.0 % / 97.1 % of round 1 leaned on a second look at 27 items.
By AI grading (Opus, Sonnet). The grading is valid under the kit's rule: on 103 SAFE decoys Opus said VULN 0 times and Sonnet 2, never both; on 58 VULN
decoys Opus missed 0 and Sonnet 1. No decoy was taken out.

Not confirmed: `b019`, `b096`, `b122` (only a controller can call, the random number is just an id), `b163` (the draw is not reached), `b040` (the owner could
pick any token anyway), `b212` (only a role can re-enter), `b227` (the call's gas limit is a stored number that is not known).

### Right by definition, or really useful to an attacker?
Both graders also said what an outsider gets. Among the confirmed alerts:

| | both say real value | split or unclear | both say no value, or only what more addresses would give |
|---|---|---|---|
| Reentrancy (45) | 23 | 6 | 16 (only passes a per-address limit at the same price) |
| Timestamp (195) | 169 | 21 | 5 |

- Reentrancy: counted strictly (both say real value), 23 of 47 alerts, 49 %. The rest is correct under the project's definition but is a weak finding.
- Assumptions about other contracts: 12 of the 45 confirmed Reentrancy functions call some other contract at all (compiler AST). For 11 at least one grader named
  a condition, and both did for 6; usually "a contract is on the allowlist" or "the token is WETH". Unlike the UnusedReturn rule, the
  alerts do not rest on another contract failing silently. For Timestamp, 89 of 195 pay through another contract (a token or NFT that must let this one pay).
- EVM check on the 47: STALE 43, BLOCKED 2, FRESH 2. The four were read by hand: three got empty arrays or stub answers from the harness, and `b200` needs
  spare ETH in the contract. None refutes the alert, but `b200` depends on that condition.

### Recall
| set | found |
|---|---|
| ICSE'23 study + SmartBugs Curated, Reentrancy, 64 different contracts | 15; 15 of 26 without the 38 "logger" contracts |
| SmartBugs Curated, bad randomness / time manipulation | 1 of 8 / 1 of 5 |
| Known attacks (DeFiHackLabs) with source in the opened folders | 0 of 11 (10 reentrancy, 1 randomness) |

- The 38 logger contracts call an outside `Log` contract that may make the call revert (honeypots). The rule is silent there on purpose; both studies count them.
- The known reentrancy attacks go through another function, another contract, a user-supplied token or a view; the rule only looks at one function and the caller's own
  hook. **It is a precise filter for a narrow shape, not a detector for these classes.**
- LuckyTiger (2022, random payout) was missed because of a bug, see below. Victims in held-back folders were not opened.

## Changed after round 2 (276c84e, not measured on new data)
- Silent when the caller needs a stored role (hasRole, `isController[msg.sender]`), and when the call has a gas limit that is not a known number.
- A result returned from inside a random branch now counts as random, and comparing with `x.selector` is no longer read as an owner check. That bug hid
  LuckyTiger and 31 other alerts. 12 of the 32 new alerts were read by Claude and look right.
- On all data seen so far: 30 alerts fewer (5 of the 7 wrong ones of round 2, and 10 confirmed ones, mostly without value for an outsider), 32 more. On the round 2
  sample that would be 185 / 187 and 45 / 45. **Development numbers, not results.**
- Still unopened: Ethereum e0 to ff, BSC 20 to ff (about 318,000 files). The new alerts of this version have to be measured there.

## Known attacks: why the rule was silent, and what changed (measured in round 3 below)
All of this is development work: the rule was changed after reading these incidents, so they can no longer measure recall. Reading and judging by Claude (AI).

| incident (source read) | why 276c84e was silent | now |
|---|---|---|
| LuckyTiger | rule bug, fixed in 276c84e | caught |
| Unicly PointFarm | `isContract` in assembly and SafeMath's own checks were read as protection | caught |
| SpankChain | call to a token the attacker chose | caught (TARGET) |
| DFX `flash` | deposit during the flash loan satisfies the balance check | caught (WINDOW) |
| HypeBears, CreatureToadz | a check inside a helper that returns true / false was lost; a balance limit was taken as protection although the token can be moved away in the hook | caught (HOOK, LIMIT) |
| NFTTrader | the counterparty is changed through another function during the NFT hook | no: rare, needs a rule of its own |
| EarningFarm | lock on `withdraw`, but the share token stays transferable | no: rare |
| N00d | shares minted before an ERC777 `transferFrom`; the token type is not in the source, and A23 calls a fixed token SAFE | no |
| Visor | the caller names a contract that is trusted to have paid | no: CallToUnknown rather than Reentrancy |
| RariCapital, Revest, Arcadia | state or hook in another contract | no |
| Sturdy | read-only re-entry through a price oracle | no |

Of the 12 incidents known only from the attack code, BarleyFinance and Grim have the WINDOW shape and Lendf.Me and Bacon need an ERC777 token; the others are mostly
cross-contract. NBL (`withdrawNft`, the NFT leaves before the stake is cleared) is the best candidate for another shape: a second entry needs the NFT back in the contract first, so
it was left out.

**Attacker gain on the 47 alerts of round 2** (graders' answers against the rule's tier; the tiers were tuned on them):

| graders say | main tier | LIMIT tier | silent |
|---|---|---|---|
| both: real value (23) | 23 | 0 | 0 |
| split (6) | 2 | 4 | 0 |
| both: only a per-address limit (16) | 2 | 14 | 0 |
| not confirmed (2) | 0 | 0 | 2 |

**On all development contracts:** 1,003 unique alerts before (rule as of round 2), 1,428 now: 55 lost, 480 gained. The gain is 449 Reentrancy (314 main, 135 LIMIT) and 31
Timestamp, nearly all Reentrancy from the assembly `isContract` bug. Most lost ones are functions only a role can call; the bug was that `return true` under a role check looked unconditional.
Claude read 30 of the main-tier gains drawn at random: 29 look right, 1 gives the attacker nothing (the amount was free to choose anyway).

**The two new shapes are rare:** 300,832 files, 5,863 with a candidate function, 10 alerts in 8 contracts. All 10 were read and look right, after about 45 wrong ones were removed by
narrowing the rule on the same files. So this is no precision estimate.

**Recall sets** (old benchmarks): one reentrancy contract more than before (SpankChain), so 16 of 64; randomness 1 of 8, time 1 of 5.

## Round 3: this version (35a8fe9) on contracts nobody here had opened
Protocol fixed first: `PREREG_round3.md`. Ethereum e0 to f7 and Polygon 00 to 5f: 86,772 files, 6,847 with a candidate function, 6,339 compiled. 7 files of held-back incidents were
removed by address first. 301 alerts were sampled, one per new cluster: 150 of 198 for Timestamp, and all 101 and 50 for Reentrancy.

| group | right / graded by both | lower bound (95 %, one-sided) | both graders: real value for an outsider |
|---|---|---|---|
| Timestamp | 129 / 133 (97.0 %) | 93.3 % | 101 of 133 (76 %) |
| Reentrancy, main | 81 / 86 (94.2 %) | 88.2 % | **68 of 86 (79 %)**; round 2 had 23 of 47 (49 %) |
| Reentrancy, limit | 38 / 41 (92.7 %) | 82.2 % | 13 of 41 (32 %) |

**98 % is not reached in any group.** By AI grading (Opus, Sonnet). Per chain: Timestamp 36 / 36 on Ethereum and 93 / 97 on Polygon; main 29 / 29 and 52 / 57; limit 17 / 18 and 21 / 23.

- **Departure from the protocol:** the provider's safeguards stopped two of Sonnet's 14 batches before any answer was written (`reasoning_extraction`). They were not run again or graded by
  someone else. So 41 alerts (17 Timestamp, 15 main, 9 limit) and 27 decoys have only Opus's verdict and are left out of the table. On those alerts Opus said VULN on 17 of 17, 12 of 15 and
  8 of 9. If every ungraded alert is counted as wrong, the results are 129 / 150, 81 / 101 and 38 / 50.
- Decoys: Opus said VULN on 1 of 107 SAFE and missed 0 of 62 VULN; Sonnet, on what it graded, 0 of 91 and 1 of 51. No SAFE decoy fooled both (bound 3.2 %). The validity limits hold on the graded part.
- `TARGET` and `WINDOW` gave only 4 alerts, so they have no figure of their own.

Errors to fix next (nothing was changed after the data was opened):

| alerts | what the rule misses |
|---|---|
| `c066`, `c187`, `c020`, `c291` (only Opus graded these) | the re-entered mint gets the same id in the same block, which already exists |
| `c136` | a checked subtraction on another slot after the hook reverts the over-mint |
| `c207`, `c030` | the hook goes to a receiver that lacks the role the function asks of its caller |
| `c047` | the supply is already raised in `_beforeTokenTransfer` |
| `c090`, `c029` | re-entry gives nothing that a normal call does not give |
| `c150`, `c264`, `c052`, `c068` | the random number cannot change the outcome (always true, or only an id), or that branch reverts |
| `c238`, `c220` | UNSURE: the answer depends on functions that were not shown |

Unopened at the end of round 3: Ethereum f8 to ff, Polygon 60 to ff, BSC 20 to ff. Recall is to be measured once on the held-back incidents, across all rules.

## Round 4: the corrected rule (a8fcd3b) on contracts nobody here had opened
Protocol fixed first: `PREREG_round4.md`, which also lists the six corrections. Ethereum f8 to fb, Polygon 60 to af and BSC 20 to 2f: 73,260 files, 6,701 with a candidate function,
6,219 compiled. 7 files of held-back incidents were removed by address first. 177 alerts were sampled, one per new cluster: 100 of 145 for Timestamp, and all 56 and 21 for Reentrancy.

| group | right / graded by both | lower bound (95 %, one-sided) | both graders: real value for an outsider |
|---|---|---|---|
| Timestamp | 96 / 100 (96.0 %) | 91.1 % | 87 of 100 |
| Reentrancy, main | 53 / 56 (94.6 %) | 86.7 % | 48 of 56 (86 %) |
| Reentrancy, limit | 19 / 21 (90.5 %) | 72.9 % | 4 of 21 |

**98 % is not reached in any group, and the corrections did not measurably raise the precision:** the numbers are the same as in round 3 within the error. The errors that were fixed did not come
back in the same form, but two came back in a new one (same-id mint `k146`, supply raised early `k035`), and new one-off errors took their place. By AI grading (Opus, Sonnet). Per chain (Ethereum, Polygon, BSC): Timestamp 7 / 7, 66 / 69, 23 / 24; main 1 / 1, 43 / 46, 9 / 9;
limit 3 / 3, 16 / 17, 0 / 1.

- All 28 batches were answered, so every alert has two graders. **Round 3 still has 41 alerts with one grader only** (17 Timestamp, 15 main, 9 limit); with those counted as wrong, round 3 is
  129 / 150, 81 / 101 and 38 / 50.
- Decoys: Opus 0 of 107 SAFE and 0 of 62 VULN wrong; Sonnet 2 and 1. No SAFE decoy fooled both (bound 2.8 %). The decoys do not have the extra writer functions that the alert pages show.
- The groups are small: even without a single error, 56 alerts would only give a lower bound of 94.8 %.

Not confirmed (nothing was changed after the data was opened):

| alerts | what the rule misses |
|---|---|
| `k039`, `k149` (same project; graders disagree) | a signature must come from `msg.sender` itself, so an ordinary contract cannot be the caller; an account with delegated code (EIP-7702) could |
| `k035` | the supply is raised in `_beforeTokenTransfer`, and the late write is only a status |
| `k146` | the id is the constant 1, so the re-entered mint reverts |
| `k000` | two conditions on `msg.value` contradict each other: the function always reverts |
| `k032` | the random addresses only pass the tokens on to the real receiver |
| `k051` (disagree) | the random id is chosen in a function that only a trusted caller can use |
| `k060` | the draw is only reached when all tickets belong to the caller |
| `k142` (disagree) | `blockhash(block.timestamp - 1)` is always zero |

Still unopened: Ethereum fc to ff, Polygon b0 to ff, BSC 30 to ff. Recall is to be measured once on the held-back incidents, across all rules.

## Limits
- Most Reentrancy alerts are mint or claim checks passed again through the ERC721 / ERC1155 receiver hook. Cross-contract and read-only re-entry
  are out of reach.
- The Timestamp class is only "time as randomness". Exact equality and short windows are not covered.
- The test folders may overlap Zellic D3 and other sealed sets. Do not count these rows for certification or train on them before a check.

## Run
```
SOLC_DIR=DIR python3 test_time_reen_typed.py            # DIR: solc-v0.8.19, solc-v0.4.24, as for rules_v13
RULES_V14_TR=1 SOLC_DIR=DIR python3 -c "import time_reen_typed as R; print(R.detect({'a.sol': open('FILE.sol').read()}))"
```
Flattened explorer files often list derived contracts first; put bases first and drop local imports, or solc refuses them.
