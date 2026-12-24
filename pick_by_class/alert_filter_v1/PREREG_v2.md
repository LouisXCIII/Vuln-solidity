# Filter version 2: protocol, written before the new contracts are scanned (2026-12-23)

**Frozen:** `alert_filter.py` and `flow_exec.py` as in commit b1649aa. Nothing in them changes after the scan starts; a crash fix in the wrapper scripts is allowed and will be named. The filter stays off.

**Question.** Are at least 98 % of the alerts it keeps right, and how many right alerts does it lose? Whether slippage counts as TOD (T1) is louis's decision and still open, so the sample is made to
stand under either answer: two groups, drawn, judged and reported apart.

- **Slippage:** SWAP_ZERO, SWAP_ROLE, FEE_SWAP, LIQ_ZERO, SWAP_QUOTE.
- **Rest:** every other shape (AccessControl, CallToUnknown, Timestamp, HASH_PRIZE). If louis says slippage is not TOD, only this group counts.

## Contracts
- The 25,781 files of the random order of `PREREG.md` (Polygon @ 5e5bbae, folders b0 to ff) that were not scanned for version 1. All of them, or as many as the time allows; the number is reported.
  No address of a held incident is among them (checked again by address against both split files of PR 22). Not opened: holdout, sealed sets, the 16 reserved Ethereum folders.
- Same rules and same rule versions as for version 1. One alert per cluster (same shape, 4-gram Jaccard >= 0.5), and no cluster that was met before, now including the 387 clusters of version 1.
- "Kept" and "dropped" as the filter says; a run over the time limit counts as dropped.

## Grading
Opus and Sonnet, new sessions, blind to rule, filter, group, decoys and each other. Right = both say VULN. Same 94 decoys and same validity rule as before; the decoys are reused.
- **Stage 1, per group:** first 100 kept and first 30 dropped alerts in the random order. A group goes on only if at most 1 of its 100 is wrong. Stopping here can only end in "not shown", so the look costs no error.
- **Stage 2, per group:** kept alerts up to 236 in total.

| per group | condition |
|---|---|
| **98 % shown** (one-sided 95 % bound, by AI grading) | at most **1 wrong in 236**; if the group has 149 to 235 kept alerts, **0 wrong in the first 149** |
| 98 % plausible, not shown | at least 98 % right among those graded |
| **fails the target** | otherwise |

- The size (236 or 149) is fixed from the number of kept clusters, before any grade is seen. A group with fewer than 149 cannot pass; then the number of files it would take is reported and the mark stays.
- **Pooled:** each group weighted by its number of kept clusters. "98 % shown" pooled only if both groups show it. The weighted share is reported in every case.
- Chance to pass if the true share right is 99 %: 32 % with 236, 22 % with 149; at 99.5 %: 67 % and 47 %. So "not shown" would not mean "false".
- Lost right alerts, per group: dropped alerts judged right, scaled to all dropped. Also the share right without the filter, weighted the same way, and Fisher's test kept against dropped.

## Expected, from development data
Slippage 192 / 196 right among kept, 23 % of right alerts lost; the rest 982 / 998 and 23 %. On the graded Polygon alerts about 97 % right in both groups together. A pass is therefore not likely.

## What this cannot show
Same limits as `PREREG.md`: AI graders can share a mistake, the run invents storage and answers of other contracts, and intent is invisible to it.
