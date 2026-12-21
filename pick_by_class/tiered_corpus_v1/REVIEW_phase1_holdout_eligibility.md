# Cloud review of Phase-1 holdout-eligibility (local, 2026-12-21)

The real binding constraint has surfaced, and it is NOT raw gold count — it is **blind-holdout-
eligible families** (gold families with ZERO clone in the post-removal train). Local's Phase-1
numbers (K=50 rule, 4.52% train loss, under budget):

| class | holdout-eligible VULN | vs pointwise 149 | vs family-wise 245 |
|---|---:|---|---|
| IntegerOU | **296** | ✅ | ✅ |
| TOD | 189 | ✅ | ✗ |
| DoS | 140 | ~ (just under) | ✗ |
| UncheckedCall | 108 | ✗ | ✗ |
| Reentrancy | 27 (+75 contested) | ✗ | ✗ |
| AccessControl | 21 | ✗ | ✗ |
| CTU | 16 | ✗ | ✗ |
| Timestamp | 16 | ✗ | ✗ |
| DoSGas | 9 | ✗ | ✗ |

## What happened (honest)
Most gold families have a **near-dup clone in the 740k-row weak train** (sbwild/scrawld/forge share
contracts with the CGT/gold set), so they are burned for a blind holdout. Clone-closure leaves only
unique-content gold → the collapse. **Right now only IntegerOU clears family-wise 245.** This is the
clone-leakage problem biting at the certification boundary — exactly what Phase 1 exists to expose.

## Critical caveat — this snapshot does NOT yet include the witness gold
The Phase-1 analysis is on the existing `release_weak_v1`. It does **not** yet include the fresh
witness manifests cloud just delivered, which are the lever precisely because they are **new
sources with potentially no train clone**:
- Reentrancy **ScBench 95 VULN + 90 SAFE** (`ENRICH_reentrancy_scbench_manifest.jsonl`) — not in the
  27. If clone-free vs train, Reentrancy → ~120+.
- IntegerOU **CVE 485** — likely already lifting IntegerOU to 296 (vs cloud's ~89 estimate).
- AccessControl **CVE-AC 13+17** + ASE-180 (pending local fetch).
- DoSGas **Gas Gauge 331** (runtime) — the 9 here must be missing the Gas Gauge merge; 331 runtime
  witnesses should dominate DoSGas holdout.

So before concluding scope, **ingest the witness manifests, clone-check them vs train, and re-run
this eligibility.** The DoSGas 9 and Reentrancy 27 are almost certainly pre-merge artifacts.

## Recommendation
1. Proceed with Phase 1 removal (approved; backup + undo path recorded) — correct.
2. **Merge the witness manifests → re-run holdout-eligibility** (this is where ScBench/CVE/Gas Gauge
   pay off). Report the post-merge table.
3. Resolve the **75 contested Reentrancy** (CGT tools disagree) by human/adjudication → may add to
   Reentrancy eligibility.
4. Set **K to the classes that actually clear** post-merge. If only IntegerOU clears family-wise,
   the claim is "98% family-wise on IntegerOU + pointwise where ≥149 + precision-coverage on the
   rest" — still honest and defensible, just narrower than hoped.

## Bottom line
The number that matters is blind-holdout-eligible, and pre-merge it is brutal (only IntegerOU
clears 245). The witness gold just delivered is the lever to lift Reentrancy/DoSGas/IntegerOU/AC —
re-run eligibility WITH it before setting the final scope. Do not conclude from the pre-merge table.
