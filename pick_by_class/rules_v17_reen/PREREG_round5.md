# Blind measurement of the new shapes: fixed before the data is read (2026-12-23)

Rule: `reen_attacks.py`, sha256 `a7e03a1cf0424a38...`, on `../rules_v14/time_reen_typed.py` `2ba15c2ae50b7d33...`. Neither changes until every number below is written down.

## Data
- BSC `tintinweb/smart-contract-sanctuary-bsc` @ 74cf9ca, mainnet folders 30 to ef.
- Only if they give fewer than 46 new clusters: Polygon @ 5e5bbae, mainnet b0 to ef, without the 8,000 files that PR 28 read for other classes. This depends on the number of clusters, never on a verdict.
- **Stay unopened:** BSC f0 to ff, Polygon f0 to ff, Ethereum fc to ff, testnets.
- Files of held incidents are skipped by address (755 addresses) before they are read. A copy of a held contract at another address would not be noticed.
- Seen before this commit: the number of files (295,765 in BSC 30 to ff, 44,931 in Polygon b0 to ff), nothing else.
- Not D3, not a sealed or holdout set. Overlap cannot be checked here, so no row may be used for training or certification.

## Sample
Prefilter `measure/cand17.py` (through `measure/fetch5.py`), the rule, then one alert per new cluster (4-gram Jaccard >= 0.5; clusters with a development alert are left out), random order, seed 20261230.
- `NFT_OUT`: at most 46 clusters. 46 is the smallest number that can still pass with one error.
- The other four shapes together: at most 20 clusters, listed one by one. They are too rare for a pass mark.

## Grading, by AI
- Opus and Sonnet, a new session per batch of 25, blind to the rule, to each other and to the decoys. Right = both say VULN. UNSURE and disagreement count as wrong.
- Definition as before (A23: a violation on a token chosen by the admin is SAFE).
- 97 decoys (`e99e49c7111b16bd...`): 63 SAFE and 34 VULN. 23 of the SAFE ones are new, near twins of development alerts of this shape: 8 with `transferFrom` instead of `safeTransferFrom`, 15 with one lock on
  every state-changing function. The VULN decoys are the older ones; none has the new shape, so how often a grader misses a real case of it is not measured (such a miss counts against the rule).
- Not valid if a grader is wrong on more than 10 % of the decoys on a side, or if the 95 % bound on shared false alarms is above 10 %.
- A batch stopped by a safeguard is not run again and not graded by anyone else. Its alerts are left out of the main number, and the number that counts them as wrong stands next to it.

## Pass mark
- `NFT_OUT` passes if the one-sided 95 % lower bound (Clopper-Pearson) is at least 90 %: 0 wrong in 29 to 45, or at most 1 wrong in 46. This is the floor proposed for letting a class alert at all, not the 98 % goal.
- Fewer than 29 clusters: too little data, whatever the graders say.
- Also reported: how many alerts both graders call `VALUE`. Recall is not measured. These numbers are never added to those of rules_v14.

## Addendum, before any new alert was read or graded (2026-12-23)
BSC 30 to ef gave 273,092 files, 3,771 candidates, 3,597 compiled, 15 alerts and only **5 new clusters**. I had expected about 30: most alerts on BSC are copies of functions already seen in development.
Polygon is being scanned as planned and cannot fill the gap. Only counts were looked at, no code and no verdict. So the pool grows, with rule, sampling, grading and pass mark unchanged:
- added in this order, each only if there are still fewer than 46 new clusters: Arbitrum @ 465b149, Avalanche @ ede8e9c, Fantom @ 0d6afff, Optimism @ 0fdedeb (the same authors' collections), mainnet 00 to ef each;
- f0 to ff of each stays unopened. These files were already used for CallToUnknown and AccessControl by another thread; this rule and this thread never saw them;
- fewer than 29 clusters in the end: no pass, as before. **Fewer than 15: nothing is graded**, and the alerts are kept unread for a later, larger round.
