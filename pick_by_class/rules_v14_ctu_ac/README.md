# rules_v14_ctu_ac: narrow CallToUnknown and AccessControl alerts (2026-12-22)

New files only. Flag `RULES_V14_CTU_AC`, **off by default**; nothing else in the repository imports this folder.
Every label below is an **AI judgement**, not a human one. This is not a 98 % certificate.

| file | what it does |
|---|---|
| `facts.py` | compiles the file (same front end as rule v13) and follows each value from its source to each sink, through modifiers, internal and library calls |
| `ctu_ac.py` | eight alert shapes; alerts only if anybody can pass every condition before and after the sink, otherwise abstains |
| `exec_confirm.py` | separate check: a stranger calls the function in a local EVM and the claimed effect is looked for. NOT_SEEN proves nothing |
| `test_ctu_ac.py`, `test_exec_confirm.py` | hand-written cases, and guarded controls for the EVM check |
| `RESULT_sample{1,2,3}_2026-12-22.jsonl` | every new alert with its verdicts; no source code |

## Result on contracts not opened before
smart-contract-sanctuary-ethereum @ 015d0105. Each sample is 60 random folders of `contracts/mainnet`, scanned after the rule was committed.
Only functions whose text was not alerted on earlier are counted.

| sample | rule | files scanned / compiled | new alerts | right | wrong | unclear | EVM confirmed |
|---|---|---|---|---|---|---|---|
| 1 | 4f6b2a8 | 72,217 / 45,183 | 171 | 157 | 8 | 6 | 138 |
| 2 | 6b5d332 | 69,712 / 43,738 | 136 | 125 | 11 | 0 | 98 |
| 3 | be6911e (this version) | 68,454 / 42,988 | 90 | 88 | 0 | 2 | 72 |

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

## What it misses
Recall is low. On the real incidents collected in PR 22 (`real_attacks_v1`, development part, AI labels) the rule at be6911e caught
**5 of 39 AccessControl and 1 of 7 CallToUnknown**. The measurement was made in that work, not here. Shapes it has no alert for:
flash-loan callbacks that do not check who started the loan, `transferFrom(anybody, this)`, open `approve` of any spender, open functions that move
the contract's own tokens, receiver hooks that do not check `msg.sender`, signature reuse, open setters of values that are not an auth address.

## Known faults
- Wrong alert found in PR 22: CoW `simulateDelegatecallInternal` always reverts after its delegatecall. Not fixed, so that the measured version stays as it is.
- A real incident (Shezmu) is skipped because its contract is called MockERC20.
- A call to another contract that is not `view` and only reverts is not seen as a guard.
- About 37 % of the files do not compile alone (mostly missing imports). They get no alert and are not in the figures.
- First-caller-wins initializers, open privileged setters without an auth variable, and pure multicall contracts are deliberate abstentions.
- The folders may overlap Zellic D3. Remove overlaps before using any row for training. D3 and `sealed_test_v2` were not opened.

## Folders read (development data from now on)
- first development: 0a 0b 17 18 26 29 30 37 3b 43 50 63 7b 7f 85 86 8c a5 a8 b8 be d5 da ed
- sample 1: 00 01 02 05 0e 10 13 15 1a 21 22 28 39 3c 3d 41 42 44 4b 4e 4f 52 59 62 6c 70 72 73 75 78 80 89 8a 8d 93 96 a1 aa b0 b1 b5 ba bf c2 c3 c4 c8 cc d0 dd e0 e2 e5 e8 ec f7 f9 fa fb fe
- sample 2: 03 04 06 11 14 19 1b 1f 20 2b 2e 32 36 38 3a 47 48 53 57 58 5b 5f 65 67 69 6a 6d 6e 6f 7d 84 87 92 97 99 9c 9d a0 a2 a6 ad b2 b4 b6 bb bc c0 c1 c5 c6 c9 d3 de e1 e3 e6 e9 f2 f5 fc
- sample 3: 07 08 09 0c 0d 0f 12 1c 1d 24 25 2a 2c 2f 34 35 45 46 51 56 5c 5d 5e 60 61 66 6b 74 7a 81 8b 8e 91 94 95 98 9a 9e a3 a4 a9 b3 bd c7 ca cb cd cf d2 d4 d7 d8 db dc ea ee f1 f6 fd ff

## Run
```
pip install pyrevm eth-abi "eth-hash[pycryptodome]"                 # only for exec_confirm.py
SOLC_DIR=~/.solcx python3 -I pick_by_class/rules_v14_ctu_ac/test_ctu_ac.py
SOLC_DIR=~/.solcx python3 -I pick_by_class/rules_v14_ctu_ac/test_exec_confirm.py
```
