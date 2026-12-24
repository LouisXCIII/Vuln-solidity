# The one-time measurement of detector v2 (second measurement of the series)

**In force from the commit that adds this file.** louis chose "Sửa thành bản 2 rồi đo lại" on 2026-12-24, 14:20 (Asia/Ho_Chi_Minh). No file after 10,000 of the registered order had been fetched or opened then.
Everything not named here is as in `../detector_v1/PREREG_final.md`: claims, units, blind grading, decoy rules, validity, T1 / U1, report.

## Attempts
v1 was measured and failed (496 / 500, 4 unconfirmed, 3 allowed). This is attempt 2. Its result is always given with attempt 1 beside it, and never added to it. The error allowed here is 2.5 % instead of 5 %, because it is a second try.

## Claims
A: at least 98 % of all alerts are right, over the classes together. B: the same without UnusedReturn, tested only if A passes. Wording if passed: "98 % theo AI chấm".

## Looks, for A and for B
| units | pass if not confirmed |
|---|---|
| 300 | 0 |
| 500 | at most 3 |
| 750 | at most 7 |

More than 7 at any time: fail. No pass at 750: fail. If B has fewer than 750 units, only completed looks count; no pass at the last completed look means "not shown".
Error at a true 98 %: 2.33 % (exact). Chance to pass at a true 99 % / 99.2 % / 99.4 % / 99.6 %: 55 % / 76 % / 92 % / 99 %.

## Contracts
- Registered order as before (SHA-256 `ff15dacb...ab44d7`), starting at file 10,001, in blocks of 5,000, until 750 units for A and 750 for B, at most 40,000 files (10,001 to 50,000).
- The units of A may be graded while the scan goes on: units keep the file order and later files do not change earlier units. If A fails, the scan stops at once and the rest stays unopened. A block counts as used once it is fetched.
- Known clusters left out: those of v1 (3,806) and all alerts of files 1 to 10,000, 4842 functions in all, SHA-256 of the list `94432334df8ec56f6ed8d95aa794c360321aa49a84070159f9bd1f92875eafbb`.
- Files whose text equals a held incident or an earlier development file are dropped by hash.

## Grading
- Claude Opus 5.6 and Claude Sonnet 5.6 (the `opus` and `sonnet` models of the agent tool on 2026-12-24), batches of at most 50, the same instructions as for v1.
- Decoys: 632, for six kits (A1 to A3, B1 to B3), drawn by `decoy_kits2.py`. SHA-256 `5fcbb2faa1f966f7a4074df3e01e981544abe790174bd67acef6c1a5a6963139`. None is like an item of an earlier kit. Some were drawn for v1's B kits, which were never graded. Each UnusedReturn SAFE decoy shows no unchecked transfer in a helper, which was the reason for Sonnet's three mistakes in v1's run.
- Limits: SAFE decoys are 21 for TOD (6 in each B kit) and 1 for CallToUnknown.
- A batch that stops for a technical reason (usage limit, crash) before it has written its answers is sent again unchanged. A batch that is refused by a safeguard is not. No answered batch is graded again.

## Frozen version
`FROZEN.json`: the 15 files of v1, unchanged, and `detector2.py`; the same 84 compilers.

## Note while claim B was being scanned (2026-12-24, before any unit of B alone was graded)
Claim A passed at the look of 500, so no more UnusedReturn units are needed. From file 15,001 the scan runs `measure_b_scan.py`: the same frozen files with the UnusedReturn rule and its check not run, which takes about half the time.
The other rules do not read its output. On files of block 3 scanned both ways, the alerts of the other classes were compared; the count is in the result file. Nothing else changes: order, looks, limits and the end at file 50,000 stay.
