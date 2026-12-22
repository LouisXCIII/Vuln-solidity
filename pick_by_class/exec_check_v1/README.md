# exec_check_v1: confirm an alert by running the contract (2026-12-22)

First class pattern: the ERC20 approve race, which definition A11 counts as TOD. Nothing here is wired into the analyzer, and
`rules_v12/` is unchanged.

| file | what it does |
|---|---|
| `approve_race_v13.py` | text rule; alerts only if `approve` overwrites the allowance and never reads the current one |
| `approve_race_exec.py` | compiles the file and runs `approve(S, 5)`, `approve(S, 7)` in a local EVM; says RACE, GUARDED, OTHER or INCONCLUSIVE |
| `test_approve_race_v13.py` | 8 hand-written tokens, checked by the rule and by the EVM |
| `RESULT_fresh_2026-12-22.jsonl` | every alert of the fresh sample (file, line, verdicts; no source) |

## Why
`TOD_V12_APPROVE_RACE` knows one spelling of the guard (`value == 0 || allowance == 0`). It also alerts on
`if (value != 0 && allowance != 0) revert()`, on `require(allowance == 0)` and on approve functions that add.

## Result
Precision = RACE / (RACE + GUARDED + OTHER), judged by the EVM. Alerts that do not compile or are INCONCLUSIVE are not in it.

| sample | v12 | v13 |
|---|---|---|
| SmartBugs-wild, 2018 code, unique functions (**development**: v13 was written after seeing it) | 587 / 675 = 87.0 % | 459 / 460 |
| 14 random folders of smart-contract-sanctuary-ethereum, 18,814 files, unique functions not seen before (**fresh**, rule committed first in 6097772) | 96 / 98 = 98.0 % | 105 / 107 = 98.1 % |
| same folders, 3,000 random alerts with copies kept | 2,284 / 2,313 = 98.7 % | 2,324 / 2,329 = 99.8 % |

- On modern unique functions v13 is **not** measurably better than v12. The gain is on old code.
- The one-sided 95 % lower bound for v13 on the fresh sample is 94.2 % over 107 functions, and those are only 41 near-duplicate clusters
  (4-gram Jaccard >= 0.5). A 98 % claim needs 149 independent alerts with no error. **This is not a 98 % certificate.**
- Both remaining v13 errors are a parent `approve` that a child contract overrides with a guard.
- Of the 170 fresh v13 alerts the EVM confirmed 105; 43 did not compile (mostly missing imports), 20 were inconclusive, 2 were wrong.
- 7,930 of the 18,814 files (42 %) carry a v13 alert, because the standard OpenZeppelin `approve` has the race.

## Limits
- Empty storage, no constructor. A guard that is switched on later by an admin is not seen.
- The property is A11's wording. It says nothing about money lost.
- The public folders may overlap Zellic D3 (the H1 holdout). Drop overlapping functions before using any row for training.
  `fn_sha256` hashes the whitespace-free function text; it is not `build_pick_v1.exact_hash`.

## Run
```
pip install pyrevm packaging "eth-hash[pycryptodome]"
python3 test_approve_race_v13.py --solc-dir DIR        # DIR holds solc binaries named 0.4.24, 0.8.28, ...
python3 -I approve_race_exec.py ALERTS.json OUT.json --solc-dir DIR
```
Sources: smartbugs/smartbugs-wild and tintinweb/smart-contract-sanctuary-ethereum @ 015d010, folders
17 18 26 30 37 63 7b 7f 85 86 8c a5 da ed of `contracts/mainnet` (random.Random(20261222)).
