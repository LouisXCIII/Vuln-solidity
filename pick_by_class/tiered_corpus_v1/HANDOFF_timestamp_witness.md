# Handoff → local agent: Timestamp — the hard one (likely stays precision-coverage)

Timestamp negatives are SOLVED (cloud delivered 133 verified SAFE families + 529 @ ~0.97 via
`ENRICH_timestamp_neg_candidates.jsonl`). The gap is **exploitable positives (~6)**. There is **no
clean runtime witness** for timestamp dependence (a miner can shift `block.timestamp` only a few
seconds, so it is exploitable only when a value-critical decision boundary sits inside that window)
→ gold must come from manually-verified sets + a value-gating filter. Honest verdict: **improvable
from ~6 to dozens, unlikely to reach 237 → keep precision-coverage with abstention.**

## What counts as exploitable-TD (the filter)
`block.timestamp`/`now` must flow into a **value-critical decision**: a `require/if` that gates an
ether transfer, a reward/price tier, a lottery/auction outcome, or a lock release — where shifting
the timestamp a few seconds changes who gets paid. Benign uses (recording a time, event logs, long
deadlines in days) are NOT exploitable. Most `block.timestamp` occurrences are benign (that is why
the negative pool is 97% clean and positives are scarce).

## Sources for local to fetch + adjudicate
- **Southeast University benchmark — Zenodo `7606610`**: 4,364 contracts, 10 types incl. TD
  **manually labeled as "timestamp decides a critical action like sending ether"** = exactly
  exploitable-TD. **Restricted / available-after-request AND Zenodo is cloud-IP-throttled → local
  requests + fetches.** This is the single best source for Timestamp positives.
- **Liu et al. "Resource 3"** (arXiv 2501.02229, public GitHub): 2,953 contracts pattern+manual;
  a 2,242 TD subset — apply the value-gating filter + re-verify a sample.
- **SmartBugs-Curated "Time Manipulation"**: EXCLUDE — it is in the protected set.
- **ESC** (40,932, keyword `block.timestamp`): weak keyword matches — mechanism-filter + adjudicate
  only; do not trust as labels.
- SWC-120 2026 paper independently argues: count TD vulnerable **only if the timestamp affects the
  outcome** — same filter; cite it for the methodology.

## Recipe
1. Fetch SEU-7606610 + Liu-2953; keep only value-gating-timestamp positives (filter above).
2. Dedup vs our ~6 + the 1,192 negative pool + protected + holdout.
3. Adjudicate a sample (manual; no clean PoC witness) → GOLD-manual; the rest SILVER with measured
   weight. Negatives already in hand (133 GOLD-SAFE + 529 @0.97).
4. If positives still < 237 after SEU/Liu (expected), **run Timestamp as precision-coverage with
   abstention**: high threshold, low coverage, report coverage honestly. Do not force it.

## After the run — report to cloud
#exploitable-TD GOLD positives after SEU/Liu + filter + dedup, and the negative count. Cloud marks
Timestamp PASS (unlikely) or precision-coverage in the final scorecard.
