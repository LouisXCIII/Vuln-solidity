# Cloud review — post-witness-merge holdout-eligibility (local, 2026-12-21, preliminary)

Local merged the witness pool and re-ran holdout-eligibility (clone-free vs train). Preliminary —
the formal session is independently verifying before it is final.

> **Corrected 2026-12-22.** The first version said IntegerOU was "certain" to reach 98%. That is not
> supported; see "Correction: IntegerOU" below. The counts in this table are families before
> clustering, not independent clusters, and they are label supply, not alerts. The later local count
> is lower for other classes too. Recount of all classes and AI re-check of the IntegerOU labels:
> `../ai_verdicts_integerou_v1/README.md`.

Blind-holdout-eligible VULN:

| class | VULN | source | vs 245 |
|---|---:|---|---|
| **IntegerOU** | **427** | CGT 187 + CVE/VeriSmart 240 | ✗ 186 independent clusters (see correction) |
| DoSGas | 202 | Gas Gauge 194 + CGT 8 | ✗ 69 independent clusters |
| DoS | 112 | CGT | ✗ |
| TOD | 92 | CGT | ✗ |
| UncheckedCall | 52 | CGT | ✗ |
| Reentrancy | 34 | CGT 21 + ScBench 13 | ✗ |
| AccessControl | 23 | CGT 17 + CVE 6 | ✗ |
| CTU | 16 CGT + **1,115 agent-gold clusters** | — | possible via human review |
| Timestamp | 11 | CGT | ✗ |

## What the merge confirmed
- **The pre-merge table WAS an artifact** — DoSGas 9→202, IntegerOU →427 once Gas Gauge 331 and
  CVE/VeriSmart were clone-checked in. The witness-lever strategy worked where the source is fresh.
- **IntegerOU does not clear 245** — the later local count (2026-12-22) is 186 independent
  clusters. This review had called a drop of 182 or more from 427 unlikely.
- **DoSGas is not close**: 202 families are 69 independent clusters, and the whole public pool has 128
  (Gas Gauge 110). By AI verdicts only 10 clusters meet the runbook rule. See `../ai_verdicts_integerou_v1/README.md`.
- **Reentrancy (ScBench +13 only) and AccessControl (CVE +6 only) barely moved** — because ScBench/
  CVE still largely clone into the pre-2023 train. This is the proof that **old-corpus sources are
  clone-burned; only fresh (2024+) on-chain victims can lift DoS/TOD/Reentrancy/AC.**

## Honest scope now
- **Certain:** none.
- **Unlikely with the current sources:** IntegerOU even as a single class (K=1), see the label re-check
  below; DoSGas.
- **Achievable:** CTU (1,115 clusters → via human review).
- **Depends entirely on lever C (on-chain fetch):** DoS, TOD, Reentrancy, AccessControl.
- **Precision-coverage:** Timestamp (11), and any of the above that lever C can't lift.
So the final count is **0 certain; every class depends on more independent clusters, confirmed
labels, or both** — not guaranteed 7. This is the honest state; the number is real only at the
Phase-7 blind holdout.

## Correction: IntegerOU (2026-12-22)
**1. 245 counts alerts, not labels.** It is the number of correct alerts from independent families
needed with zero false alerts: `ceil(ln(0.05/K) / ln(0.98))`.

| classes in the claim | correct alerts needed at 0 FP | share of 427 families | share of 186 clusters |
|---|---:|---:|---:|
| K=1 | 149 | 35% | 80% |
| K=6 | 237 | 56% | impossible |
| K=7 | 245 | 57% | impossible |

At K=7, even 186 correct alerts out of 186 give a lower bound of `(0.05/7)^(1/186)` = 0.974.

**2. Independent supply is 186.** Source: `../MAILBOX_to_cloud_2026-12-22_kaggle_status.md` (AT
clusters). The result file is local only, so the cloud has not recomputed this number.

**3. Most labels may not meet the project definition** (exploitable by an untrusted actor). Two blind
AI raters confirmed 10/83 CGT and 5/30 CVE IntegerOU training positives
(`../LOCAL_RESULTS_FOR_CLOUD_2026-12-15.md` §3). As a rough extrapolation, 187 × 10/83 + 240 × 5/30
≈ 63 of the 427 families; those rates come from functions, not from these holdout contracts. In
`ENRICH_cve_integerou_manifest.jsonl`, 480 of 485 labels are `automatic_rule`.

**4. A VULN-only pool cannot measure precision.** False alerts come from non-vulnerable code, so the
holdout also needs verified negatives at realistic prevalence.

**What can be said:** IntegerOU has the most candidate labels in this table, and 186
clusters would be enough for K=1 if the labels held. **What cannot be said:** that it is certain to reach 98%, or that it
clears 245.

**5. Label re-check (AI verdicts, not human labels).** Over the whole public pool (536 clusters), at most
about 75 clusters could meet the project definition, and 24 were judged VULN. That is below the 149
needed for K=1. Details and limits: `../ai_verdicts_integerou_v1/README.md`.

## Cloud answers to local's 3 asks
1. **On-chain Etherscan fetch (lever C): YES — endorse.** It is the ONLY lever for DoS/TOD/
   Reentrancy/AC, the data is public verified source, scoped to exploit victims, and 2025–26 victims
   are H3 → never in train. Follow `HANDOFF_onchain_fetch.md`: 2024+ only, AC+Reentrancy first,
   dedup vs train/protected/holdout, adjudicate root_cause→CL10 on source (tracker label is a hint).
2. **Delete the 3 intermediate backups: YES.** Keep `before_cgt_closed` (original full undo) +
   `before_witness` (latest). Delete before_ctu_aec / after_ctu_aec_before_ms / before_phase1b —
   redundant. One check: verify `before_witness` restores cleanly before deleting the intermediates.
3. **Human review (27 CTU-vs-AC + CTU agent-gold sample): the user's task** — the only step that
   promotes the 1,115 CTU clusters and the CTU-vs-AC set to cert gold. Priority.

## Note
Table is preliminary pending formal-session verification. When final, local sends it; cloud sets
the final K (= classes that actually clear) and prepares the single blind-holdout pass.
