# The one-time measurement of detector v1: protocol (in force since 2026-12-24)

The registered list (paths only): project files, `detector_v1/hop_dong_giu_lai_CHUA_MO.txt`.

**Status: IN FORCE.** louis saw the frozen version and chose "Đo gộp, rồi đo riêng bỏ UnusedReturn" on 2026-12-24, 10:11 (Asia/Ho_Chi_Minh).
Sections 1 to 9 do not change from this commit on. No reserved contract had been opened when it was made.

## 1. What is claimed
Among the alerts of the frozen detector on the reserved contracts, one per class and near-duplicate cluster, leaving out clusters already met in development, the share that is right.
- **Claim A, pooled:** at least 98 % over all alerting classes together. This reads louis's "98+ overal" as pooled, with silence allowed (the coordinator's reading of "làm đi"; louis may correct it).
- **Claim B, without UnusedReturn:** at least 98 % over the other alerts together. Tested only if A passes, so both use the full 5 % error and no split is needed.
- B exists because UnusedReturn gives most of the alerts (see README). A alone could pass while the other classes together are clearly under 98 %. **A is never quoted without B and the figures per class.**
- Wording if it passes: "98 % theo AI chấm". It says nothing about missed bugs, about silent classes, about people's verdicts, or about each class alone.

## 2. Contracts
- smart-contract-sanctuary-bsc @ 74cf9ca, `contracts/mainnet`, folders c0 to ff: 91,178 Solidity files. Agreed with the v2.4 thread, which had set the same folders aside. Apart from the files left out below, no thread reported computing an alert of an alerting class there. The Reentrancy v17 work scanned folders up to ef for its own shapes only; its alerts were not read, and Reentrancy is silent here. BSC 30 to bf is not used: another thread's pilot opened 2,231 files there.
- Left out by address, without opening: 81 files (real incidents of PR 22, development and held; files on the read lists of the v2.4 work). Registered: **91,097 files**.
- Order: `measure/reserve.py`, seed 20261224, from file names only. SHA-256 of the list: `ff15dacbec64148d614612aea36bec13fdf38aa467262d461bf0242c31ab44d7`.
- Not used and not opened: final holdout, D3, sealed sets, the 16 Ethereum folders kept for AC / CTU.
- The claim covers verified BSC contracts of that collection, not Ethereum, not newer code.

## 3. Scan
1. Check `detector.frozen() == []`, the solc binaries against `FROZEN.json`, and the list's SHA-256. Any difference: stop.
2. Scan files 1 to 5,000 of the order, then further blocks of 5,000, until there are 500 units for A **and** 500 for B, at most 40,000 files. Only counts are looked at. Files past the last scanned block stay unopened for a later version.
3. A file whose text equals a held incident or a development file is dropped by hash. A crash, a time limit or a file that does not compile is silence; all are counted.
4. Units (`measure/clusters.py`): one alert per class and cluster (4-gram Jaccard >= 0.5), first in file order. Clusters like an alert met in development (`measure/known.py`) are left out and counted.
5. No alert is removed, skipped or replaced by hand. No code is read by Claude before the grading is over.

## 4. Order and looks
Units keep the file order. A uses the first 200, 313 and 500 units. B uses the first 200, 313 and 500 units that are not UnusedReturn; those that A has already graded keep their verdict.

| look | pass if not confirmed |
|---|---|
| 200 | 0 |
| 313 | at most 1 |
| 500 | at most 3 |

More than 3 at any time, or no pass at 500: **fail**. If there are fewer units, only completed looks count. Error when the true share is 98 %: 3.0 % (exact, all looks); 5.0 % if graders miss a tenth of the wrong alerts.

| true share right | 98 % | 98.5 % | 99 % | 99.5 % | 99.7 % |
|---|---|---|---|---|---|
| chance to pass | 3 % | 10 % | 34 % | 80 % | 95 % |

## 5. Grading
- Opus and Sonnet, one new session per batch of at most 50, `ai_grading_kit` with GRADER.md and DEFINITIONS.md as committed in `measure/kit/`. Exact model names go into section 9 before the first batch.
- Graders see the page of `measure/items.py`. They are not told the rule, the filter's answer, that decoys exist, or the other's answers.
- **Right = both say VULN.** SAFE, UNSURE and disagreement count as wrong. No third opinion, no second try, no change after a verdict is seen.
- Decoys: at least 30 % of each kit, at least 61 SAFE and 30 VULN, spread over the alerting classes, answers from execution, compiler types or a known edit. At least a third of the SAFE ones are near twins of real alerts with one repairing edit. No decoy of an earlier kit is used again. All come from development contracts, and their file is committed by SHA-256 before the scan.
- A kit is void if a grader misses more than 10 % of either kind or the upper bound for both accepting a SAFE decoy is over 10 % (checked before any alert verdict is shown). A void kit is not graded again: the result is then "not measured".
- If a batch is refused or stopped by a model's safeguards, it is not sent again in another form. Its look is not completed: "not measured", with the counts so far, and the unanswered units counted as wrong beside it.
- A run of the code may only count against an alert, never for it. The filter's own run is not evidence for the grading.

## 6. Open points of louis, and how each answer is handled
| point | effect |
|---|---|
| T1: is slippage TOD? | "no": the `slippage` group is switched off before the scan of units, the order closes up. If the answer comes later, its units are struck from A and B and only looks that are still complete count |
| U1: do dropped `.call` / `.send` belong to UncheckedCall? | only the class name in the table per class changes; A and B stay the same because UncheckedCall would be left out of B as well |
| `transfer` without a return value | "not a fault" or "unsure": nothing changes. "Fault": v1 only misses it; the frozen version stays |

Best answered before the go, but the go does not wait for them.

## 7. Report, whatever the result
Pooled A, B; per class and per group: units, wrong, share, exact one-sided 95 % bound, share of all alerts; raw alerts per class; files scanned, compiled, with an alert; units left out as known; silent classes by name; decoy results; every alert not confirmed with both reasons. A class with at least 20 units and under 90 % right is named as failed even if A passes.
Beside it, not part of the decision: 100 confirmed units drawn at random for a person. No fault in 100 would mean at least 97 % of the confirmed ones, without relying on AI.

## 8. One time
This version is measured once. Failing is final for this version. A changed detector is a new version with a new protocol and starts after the last scanned block. Results of versions are listed side by side, never added up, and the number of attempts is always given.

## 9. Filled in before the scan
- Frozen version: the 15 files and 84 compilers named in `FROZEN.json` as of commit 9d2730c; `detector.frozen()` returned `[]`.
- Decoys: `measure/decoys.py` and `measure/decoy_kits.py`, from development contracts only. 546 decoys, 61 SAFE and 30 VULN for each of six kits (A1 to A3 for the looks of A, B1 to B3 for those of B), one per cluster, none in two kits, none like an item of the UnusedReturn kit of the same day. SHA-256 `7be46ad4782b0cd858553f0cddb77de4c1771430f9db1b2ad37ce8753a60ce90`. The file holds the answers, so it is kept in the project files under `detector_v1/key/`, away from the graders.
- Limits of the decoys: only 5 SAFE decoys exist for CallToUnknown and 29 for TOD. B2 has 6 SAFE for TOD, B3 has none for TOD or CallToUnknown. AccessControl and Timestamp fill the places. Decoy truth comes from a known edit, a guard on the page, or the run; Claude read a sample and removed decoys whose guard does not check the caller. VULN decoys are mostly alerts whose effect was seen when run, so they are no harder than the units.
- Graders: the `opus` and `sonnet` models of the agent tool on 2026-12-24, which this environment names Claude Opus 5.6 and Claude Sonnet 5.6.
- T1 and U1: still open. Slippage counts as TOD, and dropped `.call` / `.send` as UnusedReturn. The groups stay apart in every table.
- Go given by louis: 2026-12-24, 10:11.
