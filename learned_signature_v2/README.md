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
| `oracle/deployed.py` | deployed contracts from a public archive as packages for the runner |
| `learned_*.json` | learned signatures, frozen before they were measured on deployed contracts |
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
UnusedReturn signature fires on 13 of the 31 pairs with a dropped result: its "no zero check on a parameter" is an accident of the training data (removed since, see below).

## Result: later hand-written signatures, each frozen before it was scored on files not used before
| signature | alerts | real | read as |
|---|---|---|---|
| AccessControl, second (`hand_signatures_2.json`) | 59 | 12 | 25 demos or mocks, 21 guarded elsewhere, 1 unclear |
| CallToUnknown, second | 2 | 0 | 2 test harnesses |
| AccessControl, third: only where the contract guards other functions (`hand_signatures_3.json`) | 11 | 3 | 2 demos, 6 open by design |
| Reentrancy, balance gap (`hand_signatures_reentry.json`) | 10 | 10 | one project, the author of most development pairs: no independent evidence |
| Reentrancy, check, free call, write | 4 | 1 | 2 trusted factories, 1 lock under another name |

None may be used to label. For AccessControl the open question is always whether the function is meant to be public, which its code does not say.

## Result: deployed contracts (`RESULT_deployed.json`)
Source: `tintinweb/smart-contract-sanctuary-ethereum`, mainnet folders 00 to df. e0 to ff stay unopened, as PR 21 asks. PR 21 developed its rules on the same folders;
the signatures here had not seen them. Overlap with the thesis' protected data cannot be checked here, so every row is `EXPERIMENT-ONLY`.

**The trainer now drops conditions without evidence (`simplify`).** A condition stays only if the rows it keeps out are mostly wrong; a function before and
after a fix counts as such a row (`--pairs`). UnusedReturn, frozen on npm data, then measured on 748 random deployed contracts:

| signature | right / decided | undecided | recall | families |
|---|---|---|---|---|
| before: "no zero check on a parameter" | 105/105 | 13 | 0.550 | 76/76 |
| after: result dropped | 172/172 | 28 | 0.901 | 99/99 (bound 0.970) |
| hand-written rule v13 | 180/180 | 30 | 0.942 | 100/100 |

**Undecided rows now take part (`--undecided`).** They are not random: most are functions whose guard the runner cannot get past. A trainer that leaves them out
accepted "entry function, no condition on state, sender not compared" for AccessControl at 21/22 families with 31 more alerts undecided. Undecided rows now count as
wrong while searching, and a signature with more than half of its fired families undecided is not accepted.

**First AccessControl signature over the threshold.** 2,461 contracts gave 74 positive families; npm had given 15. Trained on them with undecided rows:
`L22_AC_TAKE`, "stores msg.sender in an address slot, and no condition anywhere". Frozen (`b4a419e`), then measured twice on contracts not used before:

| sample | right / decided | undecided | families | bound |
|---|---|---|---|---|
| next 1,500 contracts | 11/11 | 0 | 11/11 | 0.762 |
| the other 1,965 it could fire on | 46/46 | 4 | 40/40 | 0.928 |
| same, undecided counted as wrong | 46/50 | - | 40/43 | 0.829 |

The property is "anyone can put their own address there". Read as a vulnerability: 44 of 61 real (mostly constructors under a wrong name and `initialize` without a
lock), 7 demos from one file, 2 unclear, 8 meant to be open. It is found with discovery slack 0.3, not the default 0.15. On its own training sample it had
10 calibration families, too few.

The hand-written `HS3_AC_ODD_SETTING` does better here than on npm but not well enough: 36 alerts on both samples, 16 real, 5 unclear, 15 wrong.

**The two Reentrancy shapes fail.** Second version, first half of the candidates: 15 alerts, 8 wrong. Third version (locks recognised by what they do, gains that
are passed on left out), frozen, second half: 15 alerts, 6 right from 2 projects, 9 wrong. One of the 6 is new, `BasicMultiToken.lend`. Rule v14 fires on none.

## What the labels mean
A run label proves a property of the code (the failed call goes unnoticed, a stranger can write the owner), not that it is a vulnerability.
Stubs always succeed, so a later call that would revert on missing tokens is not seen. Rows made here must not enter a release or a certification:
`experiment.py` uses a dummy registry called `EXPERIMENT-ONLY`, because the real protected registry is not in this repository.

## Running it
    python -m learned_signature_v2.trainer --help
    python -m unittest test_learned_signature_v2 test_mine_version_pairs test_deployed_contracts
    EXEC_DIR=... SOLC_JS_DIR=... SOLC_WRAPPER=... python learned_signature_v2/oracle/test_label_by_running.py

`EXEC_DIR` holds five scripts that are on other branches: `unused_return_exec.py`, `forced_evm.py`, `approve_race_exec.py`, `approve_race_v13.py` (PR 18)
and `ur_typed.py` (PR 20). Also needed: Node, soljson builds, and `pip install pyrevm eth-abi eth-hash packaging`.
