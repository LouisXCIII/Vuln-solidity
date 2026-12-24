# detector_v1: rules, then a run of the code, then an alert or silence (2026-12-24)

First version frozen and measured once against 98 %. Off by default (`DETECTOR_V1`); nothing imports it; the flags of the single rules stay off and are not used.
No model decides anything. **All verdicts here are AI grading. The one-time run on unopened BSC contracts FAILED its rule: 496 of 500 confirmed (99.2 %), 4 not confirmed where 3 were allowed. 98 % is not shown.** See `RESULT_final_2026-12-24.md`.

| file | what it does |
|---|---|
| `shapes.py` | which rule shapes may alert, the selection rule, and why each other shape or class is silent |
| `detector.py` | one file in: rules of the allowed shapes, then the filter, then alerts, dropped alerts with the reason, or "not compiled" |
| `test_detector.py` | 13 small contracts and 8 checks of the wiring |
| `FROZEN.json` | SHA-256 of the 15 code files and 84 compilers, package versions; `detector.frozen()` compares the code files |
| `PREREG_final.md` | protocol of the one-time measurement, in force since 2026-12-24 |
| `RESULT_final_2026-12-24.md`, `.jsonl` | its result, per class and row by row |
| `PREREG_ur_floor.md`, `RESULT_ur_floor_2026-12-24.jsonl` | blind grading of UnusedReturn on development contracts |
| `measure/` | shape selection, clusters, pages for graders, registered order of the reserved contracts, freeze |

## What may alert
Graded alerts that the filter keeps; a shape needs at least 98 % right and a one-sided 95 % Wilson bound of at least 0.90 (`measure/select_shapes.py`).

| class | shapes | right / graded | of these on contracts unopened at the time |
|---|---|---|---|
| UnusedReturn | dropped bool of ERC20 `transfer` / `transferFrom`; dropped result of `.call` / `.send` | 100 / 100; 50 / 50 | none (development contracts) |
| TOD | swap with minimum 0, by anybody or by a role | 253 / 254 | 80 / 80 |
| Timestamp | hash of the block time decides a payout | 402 / 405 | 28 / 28 |
| AccessControl | open setter next to guarded functions (two shapes) | 281 / 283 | 33 / 34 |
| CallToUnknown | caller picks target or data of a call | 62 / 62 | 4 / 4 |

**These figures are too good.** The same alerts chose the shapes. Earlier, six shapes chosen for a perfect record then gave 96 of 100 on new contracts (without the filter).
Silent in v1: Reentrancy, IntegerOU, DoS, DoSGas, UncheckedCall as a class of its own, and 23 weaker or untested entries of the other classes (`shapes.SILENT`).

UnusedReturn passed its mark (at most 2 wrong in 100, 1 in 50): 150 of 150, both graders agree on all, 0 of 61 SAFE and 0 of 30 VULN decoys wrong for either. Most of those decoys are easy.

## How many alerts per class
5,998 development files (half Polygon, half Ethereum), 5,609 compiled; 953 files alert. Units = one per class and near-duplicate cluster.

| class | units | share | alerts |
|---|---|---|---|
| UnusedReturn | 982 | 86.8 % | 1,748 |
| TOD | 105 | 9.3 % | 222 |
| Timestamp | 22 | 1.9 % | 23 |
| AccessControl | 19 | 1.7 % | 19 |
| CallToUnknown | 3 | 0.3 % | 4 |

- **A pooled 98 % would mostly be a statement about UnusedReturn.** With UnusedReturn at 99.5 %, all other classes together could be right in only 88 % and the pool would still show 98 %.
  Therefore the protocol tests the pool (A) and then the alerts without UnusedReturn (B), and always shows every class.
- About 25 units without UnusedReturn per 1,000 files, so B's 500 units need about 20,000 files. Without slippage it is about 7 per 1,000: 40,000 files would then give about 290, enough for the first look only.
- The two files that make 6,000 were still running when this was counted.

## Checks
- On the 80 alerts of the allowed shapes that lie in files both runs share, the filter's answer equals the measured version 2 in 80.
- UnusedReturn now runs on the joined text (`flat.py`), as the other rules did, so multi-file sources are read too. Alerts that `exec_check_v1` cannot decide are dropped (149 of 1,897).
- Median 0.1 s per file, longest 142 s. Limits are wall-clock (40 s per rule, 240 s per alert): on a slower machine a few more alerts may turn silent.

## Not decided by louis, kept switchable
`group` in every alert: `slippage` (T1), `low_level_call` (U1, a class name only). A `transfer` declared without a return value never alerts.

## After the one-time run
v1 stays as frozen and is not measured again. A changed detector is a new version with a new protocol, starting at file 10,001 of the registered order. Three of the four unconfirmed alerts can be told by a mechanical check. That version is `../detector_v2/`, which passed; the order is now used up to file 45,000.

## Limits
An alert says that the shape is there and that the code can be run into the claimed effect with invented storage; not that money can be lost, and not that a silent file is safe. Recall is low and not measured here.
Intent (open by design, a value without meaning) cannot be seen by running code; three of the four wrong alerts in the filter's last measurement were of that kind.

```
pip install pyrevm eth-abi "eth-hash[pycryptodome]"
SOLC_DIR=DIR python3 -I test_detector.py
SOLC_DIR=DIR python3 -I detector.py FILES.txt OUT.jsonl
```
