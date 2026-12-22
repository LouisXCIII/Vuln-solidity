# rules_v14: narrow alerts for Timestamp and Reentrancy (2026-12-22)

Research rule by Claude, off by default (`RULES_V14_TR=0`), not wired into the analyzer. v10 to v13 are unchanged.

| file | what it does |
|---|---|
| `time_reen_typed.py` | the rule: walks each entry function on solc's typed AST, through modifiers, internal and library calls |
| `reen_exec.py` | runs one alerted Reentrancy function: does a second entry at the moment of the call pass the same checks? |
| `RESULT_fresh_2026-12-22.jsonl` | every graded alert: file, function, both graders' verdicts and reasons, EVM verdict; no source |
| `test_time_reen_typed.py` | 37 hand-written functions (14 that must alert, 23 that must not) |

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

## Result (rule as of 7d30a95)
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

## Changed after the result (this version, not measured on new data)
The four rule errors are fixed: a slot that only has to be above zero and grows, an id counter that moves only in a side branch before the
call, a branch on a slot this call has just set. On the graded sample this drops those four alerts and one confirmed one. These are
development numbers. Folders b0 to ff of the same repository are unopened and can hold the next test.

## Limits
- Most Reentrancy alerts are mint or claim limits that a contract can pass through the ERC721 / ERC1155 receiver hook. Under the project's
  definition they count; the loss is usually free or extra tokens, not a drained vault. Cross-contract and read-only re-entry are out of reach.
- Recall was not measured. The rule is silent on most contracts by design.
- The Timestamp class is only "time as randomness". Exact equality and short windows are not covered.
- The test folders may overlap Zellic D3 and other sealed sets. Do not count these rows for certification or train on them before a check.

## Run
```
SOLC_DIR=DIR python3 test_time_reen_typed.py            # DIR: solc-v0.8.19, solc-v0.4.24, as for rules_v13
RULES_V14_TR=1 SOLC_DIR=DIR python3 -c "import time_reen_typed as R; print(R.detect({'a.sol': open('FILE.sol').read()}))"
```
Flattened explorer files often list derived contracts first; put bases first and drop local imports, or solc refuses them.
