# safe_labeler_v1: label SAFE functions automatically, stay silent otherwise (2026-12-23)

Off by default; nothing imports it. **On 2026-12-24 louis approved the four passing classes for v2.4 on a condition:** duplicates of D3 and val are removed, and 20 functions per class are read again with none wrong. Until then no label enters training data. Every verdict below is by two blind AI graders (Opus and Sonnet), not by people.
Pass mark, committed before each test: at most 1 of 100 not called SAFE by both (`PREREG_2026-12-23.md`, `PREREG_ADDENDUM_2026-12-23.md`, `PREREG_round2_2026-12-23.md`).

| class | how the label is made | right / graded | lower bound | decoys called VULN by both | result |
|---|---|---|---|---|---|
| UncheckedCall | signatures learned from runs | 100 / 100 | 97.0 % | 29 / 30 | **pass** |
| UnusedReturn | signatures learned from runs | 100 / 100 | 97.0 % | 29 / 30 | **pass** |
| Reentrancy | every place proven, not learned | 100 / 100 | 97.0 % | 30 / 30 | **pass** |
| IntegerOU | every place proven, not learned | 100 / 100 | 97.0 % | 29 / 30 | **pass** |
| DoS | every place proven, not learned | 98 / 100 | 93.8 % | 30 / 30 | **not passed**, no labels |
| TOD | signatures learned from runs | 72 / 79 | 84.0 % | 26 / 30 | **not passed**, no labels |

Bounds are one-sided 95 %. One function per new clone family. A label `null` means "do not know"; it is never a sign of a bug, and a function without a row was not judged.

## Use
```
SOLC_DIR=DIR python3 label_files.py FILES.txt OUT.jsonl     # UncheckedCall, UnusedReturn
SOLC_DIR=DIR python3 proof_files.py FILES.txt OUT.jsonl     # Reentrancy, IntegerOU
```
Whole .sol files only. Both read the typed AST and run nothing. The two failed classes are left out of the output.

## Calls and TOD (learned)
Teacher: `exec_check_v1` runs each call succeeding and failing; `tod_exec.py` varies the caller's own minimum, or approves twice. Student: the signatures in `bank.json` on the atoms of `flag_atoms.py`.
A function is SAFE only if every site is. Test: Arbitrum mainnet 00 to 1f (TOD: 00 to 7f) and Ethereum c2 c4 c5 c6 c7.

| new families of the test | student: not safe by the run | SAFE families covered | hand check of the v2.2 plan (step 1b): not safe by the run |
|---|---|---|---|
| UncheckedCall | 0 of 656 | 656 of 761 | 50 of 798 |
| UnusedReturn | 0 of 349 | 349 of 391 | 15 of 404 |
| TOD | 1 of 57 | 56 of 78 | 74 of 151 |

The learned signatures come down to three plain facts: the flag is required, or a branch on it reverts, or it is returned (with a call to a stored address). 76 % of the labelled test functions use `require`.
TOD failed because a second way to lose money (a price read on-chain, a fee without a maximum) sat next to the bounded swap.

## Reentrancy and IntegerOU (proven)
`proofs.py` lists every external call, or every arithmetic operation and narrowing cast, in the function and all it reaches, and wants a reason for each one. **This part is written by hand, not trained**, because no
run can show that a function is safe. Test: 24,000 of 45,262 files of the BSC sanctuary (@ 74cf9ca, folders 30 to 4f), never opened by a rule thread. In new families: Reentrancy SAFE 5,790 functions in 2,669 families,
IntegerOU 6,022 in 967.
- IntegerOU covers code below Solidity 0.8 only. For 0.8 and later it gives no row, since the version alone would give the label away.
- Reentrancy follows A23: calls to a token that only the owner can set are SAFE. 62 of the 100 graded functions rest on that. If louis changes A23 for ERC777 tokens, those labels fall.
- **Attempt to refute by running** (`measure/refute.py`, 1,151 labels): only about 400 runs say something. 388 found nothing wrong, 10 were blocked by the code, 8 raised a flag. All 8 were read by Claude and none stands: six are Compound's
  `mulUInt`, which detects the wrap and returns an error; two pay a fixed fee address. The other 745 could not be judged this way (the call was not run, never finished, or no open call exists).
- **Known bugs**: of 175 functions called VULN by both graders in PR 21 and PR 26 that are judged here, none is SAFE in the frozen version (one name match is another overload). Real attacks, dev rows of PR 22 only: none of those that
  compile and are judged is SAFE; most of the 36 files do not compile alone. Both sets were used to repair the code, so they are not a test.
- DoS failed by one: a presale refund whose record is never cleared, and a staking function where the graders split.

## It hardly cleans the old weak rules
On the first 1,200 test files the old rules (`vulnerability_analyzer.py`) hit 1,506 functions for Reentrancy and 2,185 for IntegerOU. The labeller calls **41 and 3** of them SAFE. Most hits are in library, internal or view functions, or in
code of 0.8 and later, which it does not judge. So these labels are useful as hard negatives, not as the filter for wrong positives that was hoped for. A cheaper filter for IntegerOU is the definition itself: of 1,528 hits in files that
were judged at all, 1,188 are in files compiled with 0.8 or later, where only `unchecked`, casts and assembly can wrap. That is a count, not a measured precision.

## Limits
- Two AI graders can share a mistake. The sample shows precision of the label on sanctuary files, not on the sources of v2.2: read 20 per class again there.
- The split of UncheckedCall and UnusedReturn is a draft (U1-A), not decided by louis.
- Decoys for Reentrancy, IntegerOU and DoS are Ethereum functions, the graded ones are from BSC, so a grader could tell them apart by style.
- Overlap with D3 and the other protected sets was not checked; the registry is on louis's machine. The folders named above are development data from now on.
- A model that sees many such negatives can learn "a `require` means safe" or "SafeMath means safe". Measure it on functions that have both a check and the bug.

## Files
`flag_atoms.py`, `tod_atoms.py`, `student.py`, `bank.json`, `attach_flags.py`, `apply_safe.py`, `tod_exec.py`, `label_files.py`: learned part. `proofs.py`, `proof_files.py`: proven part. `test_*.py`: small contracts with known answers.
`measure/`: sampling, scoring, refutation, kit texts. `RESULT_*.jsonl`: verdicts and runs, no source.
Correction to `PREREG_round2`: it says 174 known VULN functions; the count is 175.
