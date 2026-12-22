# IntegerOU label re-check and cluster recount (2026-12-22)

**The verdicts are AI labels, not human labels.** One model (`claude-opus-5-6`) made them; no exploit was run and `human_verdict` is
empty in every row. Do not use them as gold, for training, for threshold tuning, or to certify 98 %.

## Result
Neither IntegerOU nor DoSGas has enough supply for a 98 % claim, not even alone (K=1 needs 149 correct alerts from independent
clusters with 0 false alerts).

### IntegerOU, whole public pool (before the train-clone filter): 1,093 families = 536 AT clusters
Definition: exploitable by an untrusted actor; owner-only and trusted-only operands are SAFE.

| part | what was judged | clusters | VULN | UNSURE | SAFE |
|---|---|---:|---:|---:|---:|
| CVE | all 485 rows | 161 | 19 | 4 | 138 |
| CGT, not from Zeus | all, one contract per cluster | 9 | 8 | 0 | 1 |
| CGT, from Zeus | random sample of 59 clusters | 59 of 376 | 0 | 3 | 56 |

- CVE and non-Zeus parts share 3 clusters: together 167 clusters, 24 VULN and 4 UNSURE. Three of the 24 are teaching examples.
- The other 369 clusters are Zeus only. With 0 VULN in 59, the one-sided 95 % upper bound is 5.0 % (about 18 clusters). If all 3
  UNSURE are VULN, it is 12.6 % (about 47).
- **Pessimistic estimate: 24 + 4 + 47 = 75 clusters, below 149**, before the train-clone filter that already cut the pool to 186.
- Main reason: in 391 of the 485 CVE rows only the owner, admin or minter can trigger the wrap (351 by the located function, 40 by the
  CVE text). In 48 more the wrap needs a price that only the owner sets.

### Other classes: independent clusters
Highest lower bound = every cluster alerted correctly, 0 false alerts, K=1: `0.05^(1/n)`.

| class | public pool | local, eligible (mailbox 2026-12-22) | highest lower bound from the local count |
|---|---:|---:|---:|
| IntegerOU | 536 | 186 | 98.4 % (before the label problem above) |
| TOD | 280 | 120 | 97.5 % |
| UncheckedCall | 184 | 82 | 96.4 % |
| DoSGas | 128 | 69 | 95.8 % |
| DoS | 167 | 66 | 95.6 % |
| Reentrancy | 61 (CGT only) | 25 | 88.7 % |
| Timestamp | 107 | 16 | 82.9 % |
| CallToUnknown | 24 (CGT only) | 14 | 80.7 % |
| AccessControl | 26 (CGT only) | 313, mostly AI-judged labels | not usable until the labels are confirmed |

UnusedReturn is not in the local list, so nothing is said about it.

**DoSGas.** The 331 Gas Gauge rows are 317 distinct addresses and 110 clusters; with CGT the class has 128. That is below 149 whichever
definition is used. Under the runbook rule, the AI verdicts of PR 9 leave 10 VULN clusters (4 Gas Gauge, 6 CGT) and 2 UNSURE.

## Method and limits
- `cluster_public_pool.py` applies the AT rule of `holdout_independence.py`. It reads no holdout, split or eligibility list.
  SolidiFI (injected bugs) and SmartBugs-curated are left out. Boilerplate is counted on this public pool, so counts can differ from local.
- CVE rows were judged on the function located by CVE-Smart-Contracts. Owner-only functions were found by script (modifier or sender
  check), identical functions were judged once, and rows without a location by the CVE text. A script also searched the rest of each
  contract for unguarded arithmetic on parameters; that added one VULN (CVE-2018-13698). It can miss other functions.
- Zeus sample: 59 random clusters, one contract each, reading the functions with raw arithmetic. The same search over all Zeus contracts
  showed one clear VULN outside the sample (an open mint in a test token) and a few unclear ones, consistent with the bound.
- 2018-era code, almost all Solidity 0.4: any claim from this pool covers only that era.

## What only the local machine can settle
1. The list of the 186 eligible IntegerOU clusters (`RESULT_holdout_independence.json` inputs, `CGT_PHASE1_PLAN.json`,
   `WITNESS_PLAN.json`), to intersect with these verdicts.
2. The Reentrancy and AccessControl witness sources, to recount those clusters.
3. A human check, starting with the 24 VULN and 4 UNSURE clusters and a sample of the owner-only rows.
