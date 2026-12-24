# Round 3 on unopened contracts: fixed before the data is read (2026-12-22)

Rule: `time_reen_typed.py`, sha256 `55cd2598cd93d007...`, as committed together with this file. It is not changed until every number below is written down.

## Data
- Ethereum: `tintinweb/smart-contract-sanctuary-ethereum` @ 015d010, `contracts/mainnet` e0 to f7. **f8 to ff stay unopened.**
- Polygon: `tintinweb/smart-contract-sanctuary-polygon` @ 5e5bbae, `contracts/mainnet` 00 to 5f. **60 to ff and testnet stay unopened**, and so do BSC 20 to ff.
  Polygon is a new chain for this rule; results are also given per chain.
- Development data = everything read before (Ethereum 00 to df, BSC 00 to 1f). A function seen in an alert there, or in a near-duplicate cluster with one, is left out.
- Contracts of incidents held back for the final recall test are removed by address before anything is read (`measure/held.py`: 755 addresses named in the
  44 held incidents and in the rows not marked dev in PR 22; the script prints counts only).
- Seen before this file was committed: the number of files per folder, nothing else. Another thread read some Ethereum folders for UnusedReturn; nothing of that was used.
- Not D3, not a sealed or holdout set. Overlap cannot be checked here, so no row may be used for certification.

## Sample
Candidates come from the text prefilters `cand.py` and `cand2.py`. One alert per cluster (4-gram Jaccard >= 0.5), random order, seed 20261226. Three groups, reported separately:

| group | alerts | at most |
|---|---|---|
| Timestamp | `TIME_V14_RANDOM_PAYOUT` | 150 |
| Reentrancy, main | `HOOK`, `VALUE`, `TARGET`, `WINDOW` | 175 |
| Reentrancy, limit | `LIMIT` (only passes a per-address limit); a cluster that also has a main alert counts as main | 60 |

## Grading (as in round 2)
- Every item is shown in full, with a second entry function where the alert depends on one, and the names of the contract's other public functions. Nothing is graded twice.
  UNSURE and disagreement count as wrong.
- Two graders (Opus, Sonnet), a new session per batch, blind to the rule, the groups, each other and the decoys. Right = both say VULN.
- 169 decoys: the 161 of round 2, and 8 for the two new shapes (4 VULN: development alerts traced by Claude; 4 SAFE: the same kind with a lock on the functions shown). The graders'
  sessions are new, so they have not seen the old ones.
- Not valid if a grader misses more than 10 % of the decoys on a side, or the bound on shared misses is above 10 %.
- Reported per group: right / total, one-sided 95 % lower bound (Clopper-Pearson), every alert not confirmed, and how many alerts both graders call `VALUE`.
  **Main question:** does the main group give an outsider something of value more often than the 49 % of round 2? "At least 98 %" is only said if the lower bound reaches 98 %.
- All results are "by AI grading". Recall is not measured in this round.
