# rules_v14: narrow alerts for Timestamp and Reentrancy (2026-12-22)

Research rule by Claude, off by default (`RULES_V14_TR=0`), not wired into the analyzer. v10 to v13 are unchanged.

| file | what it does |
|---|---|
| `time_reen_typed.py` | the rule: walks each entry function on solc's typed AST, through modifiers, internal and library calls |
| `reen_exec.py` | runs one alerted Reentrancy function: does a second entry at the moment of the call pass the same checks? |
| `RESULT_fresh_2026-12-22.jsonl` | every graded alert: file, function, both graders' verdicts and reasons, EVM verdict; no source |
| `RESULT_round2_2026-12-22.jsonl`, `PREREG_round2.md`, `measure/` | round 2: every graded alert, the protocol, the scripts as they were run (paths of the cloud machine) |
| `test_time_reen_typed.py` | 42 hand-written functions (16 that must alert, 26 that must not) |

## The shapes
- `TIME_V14_RANDOM_PAYOUT`: a hash over `block.timestamp` is reduced with `%`, and the result decides who is paid, how much, which token is
  minted, or whether the payment happens. Not: hashes used as ids, `timestamp % 1 days`, functions only the owner can call.
- `REEN_V14_VALUE` / `REEN_V14_HOOK`: control goes to the caller (a call with value, or the ERC721 / ERC1155 receiver hook of a safe mint)
  after a check on storage slot L and before the write to L that would make the check fail. Not: any lock, a second check that already
  fails, `tx.origin == msg.sender`, owner or role only, ERC721A's own re-entry check, `balance -= x` under checked arithmetic (the outer
  subtraction reverts), an id taken from a counter that is still old (the same id cannot be minted twice), refunds, cooldowns, a
  slot checked again after the call, honeypots that log to an outside contract.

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

## Changed after round 2 (this version, not measured on new data)
- Silent when the caller needs a stored role (hasRole, `isController[msg.sender]`), and when the call has a gas limit that is not a known number.
- A result returned from inside a random branch now counts as random, and comparing with `x.selector` is no longer read as an owner check. That bug hid
  LuckyTiger and 31 other alerts. 12 of the 32 new alerts were read by Claude and look right.
- On all data seen so far: 30 alerts fewer (5 of the 7 wrong ones of round 2, and 10 confirmed ones, mostly without value for an outsider), 32 more. On the round 2
  sample that would be 185 / 187 and 45 / 45. **Development numbers, not results.**
- Still unopened: Ethereum e0 to ff, BSC 20 to ff (about 318,000 files). The new alerts of this version have to be measured there.

## Limits
- Most Reentrancy alerts are mint or claim limits that a contract can pass through the ERC721 / ERC1155 receiver hook. Cross-contract and read-only re-entry
  are out of reach.
- The Timestamp class is only "time as randomness". Exact equality and short windows are not covered.
- The test folders may overlap Zellic D3 and other sealed sets. Do not count these rows for certification or train on them before a check.

## Run
```
SOLC_DIR=DIR python3 test_time_reen_typed.py            # DIR: solc-v0.8.19, solc-v0.4.24, as for rules_v13
RULES_V14_TR=1 SOLC_DIR=DIR python3 -c "import time_reen_typed as R; print(R.detect({'a.sol': open('FILE.sol').read()}))"
```
Flattened explorer files often list derived contracts first; put bases first and drop local imports, or solc refuses them.
