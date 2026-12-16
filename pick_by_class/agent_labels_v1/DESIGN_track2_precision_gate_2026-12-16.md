# Track 2 design: family-level precision gate (formal session, 2026-12-16)

Input for a PREREG written by the dataset session. Numbers below were computed from local files (no rating, no labels read).

## 1. Sample size (one-sided exact Clopper–Pearson, α = 0.05)
Alerted independent families needed on the HOLDOUT for the lower bound to reach the target:

| target | 0 FP | 1 FP | 2 FP | 3 FP | 4 FP |
|---|---|---|---|---|---|
| 0.98 | 149 | 236 | 313 | 386 | 456 |
| 0.95 (0 FP) | 59 | | | | |
| 0.97 (0 FP) | 99 | | | | |
| 0.99 (0 FP) | 299 | | | | |

Dev needs a comparable number to choose the threshold, so roughly 2× in total.

## 2. Supply in the D2 reserve (788 contracts, 25,309 functions; S+D v7 ensemble scores)
"Independent" must mean a near-duplicate cluster, not a contract key: Zellic is template-heavy (token clones).
Greedy clustering of each contract's top-scoring function at 4-gram Jaccard ≥ 0.5:

| class | threshold | alerted contracts | independent clusters |
|---|---|---|---|
| UnusedReturn | 0.5 / 0.9 / 0.99 | 455 / 148 / 116 | 270 / 83 / 58 |
| TOD | 0.5 / 0.9 / 0.99 | 369 / 342 / 335 | 57 / 38 / 34 |

Conclusion: the D2 reserve cannot support a 98 % gate (needs ≥ 149 independent alerted clusters on the holdout alone,
about 300 with dev). TOD is especially template-concentrated (≈ 340 alerted contracts collapse to ≈ 35 clusters).
v7/v8 already sampled from this reserve, so it is partly spent.

## 3. Recommended plan
1. **Fresh pool D3** from Zellic smart-contract-fiesta (48,087 contracts): new seed, exclude every D2 key, same
   fetch/verify and formal dedup (function-level protected exclusions; seal-hit contracts dropped). Start with 6,000
   contracts and grow only until the counted clusters (no labels needed) reach the §1 targets for the chosen class.
2. **Unit = near-dup cluster** (4-gram Jaccard ≥ 0.5 on the candidate function, computed BEFORE rating), one candidate per
   cluster = the top-scoring function by the frozen model (for UR the v12 rule, see 4). Clusters split dev/holdout by hash
   of the cluster id, disjoint, fixed before rating.
3. **Rate only what is needed:** dev — all cluster candidates above a low floor (to choose the threshold); holdout — only
   candidates above the frozen threshold (precision), plus a uniform random subset of non-alerted holdout candidates
   (recall / abstention estimate). UNSURE counts as an error for precision and as positive for recall, as in
   precision_gate_v8 @272d2b2.
4. **What to gate:** UnusedReturn — the frozen v12 template rule is the product (v8: .953); gate the rule and rule ∪ model
   at a high threshold, not the model alone. TOD — the S+D+W4 ensemble. Other classes are not gateable on modern code
   (prevalence ≈ 0 in waves 3–4 and v7–v8).
5. **Targets:** pre-register 0.98 as the goal but also report the largest target the holdout supports (0.95 needs 59
   independent alerts at 0 FP); state plainly if 0.98 is not reachable with the available clusters.
6. **Raters:** decision kit → two different model families (Opus + Fable) plus Sonnet tie-break under the A5 QC gate; if
   only Opus is available, record the same-model caveat and do not call the result final. Items carry contract name,
   callers and same-contract helper bodies (A17); verdicts that depend on unseen code are UNSURE.
7. **Leakage:** D3 candidates near-duplicate (J ≥ 0.5) to any wave-1–4 training item are reported separately; the gate is
   reported on all clusters and on the no-neighbour subset (A22: TOD gains partly from template recall).
8. **One look:** threshold frozen on dev and committed (with model/rule hashes) before any holdout item is rated.
