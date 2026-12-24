# Addendum before the AccessControl test (no test file has been run)

- Bank: `bank_ac.json`, entries with `keep: true`, frozen in this commit. One prediction = any kept entry fires.
- Learning labels were corrected by reading: 134 OPEN families that a loose cover pointed at (44 real, 15 unclear and dropped, 75 safe). Reader: Claude, who also wrote the learner. Not independent.
- The reading reused calibration folds, so the calibration figures inside the bank are optimistic. Only the test counts.
- Test files: 39,590 files in the 55 folders of `PREREG_2026-12-22.md`. None has an address held in PR 22. Seven learning files had one; their 2 rows (weak negatives, never read) were removed.
- Judging: EFFECT = right, GUARDED = wrong, OPEN = read one by one, unclear = wrong. Families seen in learning are removed first. Unit = family, right only if every judged row is right.
- Reported for the bank and for the hand rule be6911e on the same rows: right / fired families with the one-sided 95% bound, EFFECT families found by each, by both, by neither.
- Gate: lower bound 0.80, also on families where the hand rule is silent.
- These folders were already read for the hand rule (sample 3), so they are fresh for the bank and NOT fresh for the rule. This favours the rule.
