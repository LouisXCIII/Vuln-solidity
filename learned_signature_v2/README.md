# learned_signature_v2: signatures that can be accepted with few samples (2026-12-22)

Research package. Nothing here is wired into the analyzer or into a release; a signature only ever adds a weak positive label.

| file | what it does |
|---|---|
| `trainer.py` | trainer v2: shortlist on discovery folds, one exact test on the calibration folds, absent atoms allowed |
| `atoms.py` | mechanism atoms from solc's typed AST (function with modifiers and helpers; one call site) |
| `hand_signatures*.json` | signatures written by hand, each frozen before it was measured |
| `guard_atoms.py`, `reentry_atoms.py` | atoms of the later hand-written signatures |
| `oracle/mine_version_pairs.py` | functions that gained a protection between two npm versions |
| `oracle/label_by_running.py` | labels for five classes made by running npm contracts in a local EVM |
| `oracle/experiment.py`, `oracle/score_hand.py` | the comparisons below |
| `RESULT_*.json` | the numbers below |

## Why v1 accepted nothing
v1 shares its 5 % error between every conjunction it tries and calibrates on fold 2 alone. With no error at all a signature still needs this many
families there: 67 with 64 atoms, 52 with the 24 or so C: atoms of `build_signature_rows_v1.py`. v2 tests at most five and pools folds 2-4: 21. One
hypothesis written beforehand needs 14.

## Result: UnusedReturn, labels from running the code
2,692 npm files not opened when the design was frozen (commit `db5c441`), folds 2-4, copies and near copies removed.
`undecided` counts alerts whose run gave no label; they are in none of the other columns.

| trainer, atoms | signatures | right / decided alerts | undecided | recall | families |
|---|---|---|---|---|---|
| v1, token or typed | 0 | 0/0 | 0 | 0 | 0/0 |
| v2, token | 0 | 0/0 | 0 | 0 | 0/0 |
| v2, typed | 1 | 68/68 | 27 | 0.723 | 28/28 (bound 0.899) |
| hand-written rule v13 | - | 75/75 | 23 | 0.798 | 26/26 (bound 0.891) |

The learned signature is "return value dropped, no zero check on a parameter", close to what v13 already does. No other class passed.
For TOD that is correct: 96 % of its decided rows are positive to begin with.

## Result: two hand-written signatures, frozen first (commit `46de8d7`): both fail
On 1,811 further files (`RESULT_hand_signatures.json`): AccessControl 14 alerts, 1 right, 2 unclear, 11 wrong; CallToUnknown 27 alerts, 2 right,
1 unclear, 24 wrong. The run decided only 1 and 2 of them, all right, so precision over decided alerts would have read 100 %. The runner decides
simple functions, and simple functions are the unguarded ones. **Never quote a precision from these labels without the undecided count.**

## Result: searching for a storage in which Reentrancy can be decided: not worth it
`--repair-reentrancy` changes the storage slots a function reads until the outsider gets control (at most 14 steps, 2 s for each setup). Stopped after
59 of 320 planned files: of 187 undecided functions it decided one, as negative. The first run left 4,028 of 4,337 functions undecided.

## Result: positives from published fixes (`oracle/mine_version_pairs.py`)
10,370 versions of 1,494 npm packages, up to ten each. A function that gained a caller check, a lock or a safe transfer between two versions is a
candidate; the old text is the positive, the new text its twin.

| class | functions that gained the protection | real flaw when read | unclear |
|---|---|---|---|
| AccessControl | 64 | 18 (28 %) | 8 |
| Reentrancy | 61 | 8 (13 %), from 2 projects | 0 |
| UnusedReturn | 45 | not read | |

Better than reading alerts of the old rules at random, but **"a guard was added later" is not a label**: most locks are a precaution, most added modifiers a
redesign. The clean script finds 169 of the 170 pairs of the first one (`OVM_ExecutionManager.run`, unclear, is missing).

What the rules do on the real pairs that compiled, held-out half (`RESULT_version_pairs.json`): the second AccessControl signature fires on 2 of 11 old texts
and on no new text, rule v14 (PR 21) on 0 of 2 Reentrancy texts (0 of 8 with the development half). Precise, but they miss most real fixes. The learned
UnusedReturn signature fires on 13 of the 31 pairs with a dropped result: its "no zero check on a parameter" is an accident of the training data.

## Result: later hand-written signatures, each frozen before it was scored on files not used before
| signature | alerts | real | read as |
|---|---|---|---|
| AccessControl, second (`hand_signatures_2.json`) | 59 | 12 | 25 demos or mocks, 21 guarded elsewhere, 1 unclear |
| CallToUnknown, second | 2 | 0 | 2 test harnesses |
| AccessControl, third: only where the contract guards other functions (`hand_signatures_3.json`) | 11 | 3 | 2 demos, 6 open by design |
| Reentrancy, balance gap (`hand_signatures_reentry.json`) | 10 | 10 | one project, the author of most development pairs: no independent evidence |
| Reentrancy, check, free call, write | 4 | 1 | 2 trusted factories, 1 lock under another name |

None may be used to label. For AccessControl the open question is always whether the function is meant to be public, which its code does not say.

## What the labels mean
A run label proves a property of the code (the failed call goes unnoticed, a stranger can write the owner), not that it is a vulnerability.
Stubs always succeed, so a later call that would revert on missing tokens is not seen. Rows made here must not enter a release or a certification:
`experiment.py` uses a dummy registry called `EXPERIMENT-ONLY`, because the real protected registry is not in this repository.

## Running it
    python -m learned_signature_v2.trainer --help
    python -m unittest test_learned_signature_v2
    EXEC_DIR=... SOLC_JS_DIR=... SOLC_WRAPPER=... python learned_signature_v2/oracle/test_label_by_running.py

`EXEC_DIR` holds five scripts that are on other branches: `unused_return_exec.py`, `forced_evm.py`, `approve_race_exec.py`, `approve_race_v13.py` (PR 18)
and `ur_typed.py` (PR 20). Also needed: Node, soljson builds, and `pip install pyrevm eth-abi eth-hash packaging`.
