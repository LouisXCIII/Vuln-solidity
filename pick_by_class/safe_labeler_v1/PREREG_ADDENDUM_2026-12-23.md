# Addendum before the test (no test file has been run)

- Student: the readable signatures in `bank.json`. The boosted trees became a random forest; it made 10 errors on 1,020 calibration families and
  the signatures none on 954, so the signatures are the student that is tested. The forest is not graded.
- Learning labels are stricter than the plan: a function that branches on the flag but goes on after a failure counts as "not SAFE", because the
  definitions do not settle it. The student stays silent there.
- Two blind spots of the experiment were closed in the reader, not in the labels: a flag checked only after the loop that sets it, and a flag checked
  only under another condition. Both are silent (`late`, `sometimes`).
- TOD test files: Arbitrum mainnet 00-7f (not 00-1f), because functions with a bound are rare: 27 swap families and 30 approve families in 42,637 learning files.
  UnusedReturn and UncheckedCall stay at Arbitrum 00-1f. Ethereum c2 c4 c5 c6 c7 for all. Arbitrum files with imports are joined by `flat.py` of PR 24.
- Decoys: functions that the experiment found NOT SAFE, one per family; for calls half of them have a flag that is overwritten, cleared or never read.
- A TOD function counts as bounded only for the action it contains (approve, or router calls with a minimum).

## Second addendum, 2026-12-23, while the test folders were running and before any test result was read
- With 59 to 99 gradable functions a class passes only without a single miss (the plan did not say).
- Decoys are taken only from clear cases: no trace of the failure (IGNORED), RACE, or a zero minimum. OTHER and DIFFERS are not used as decoys, because the definitions do not settle them.
- Graders see the text of `measure/kit/`. The split of UncheckedCall and UnusedReturn there is a draft that louis has not decided.
- The package "training data from filtered rule alerts" moved to another thread (v2.4); only the SAFE labeller is measured here.
