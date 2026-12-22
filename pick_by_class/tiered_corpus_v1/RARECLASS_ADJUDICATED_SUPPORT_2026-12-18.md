# Rare-class support after local adjudication + dedup — 2026-12-18

> **Corrected 2026-12-22.** The "backbone recovered" update on DoSGas (331) does not hold: 110 independent clusters, 4 by AI
> verdicts under the runbook rule. The counts below are labelled families, not independent clusters or
> alerts, so their "PASS" / "certify-track" marks do not hold. Recount: `../ai_verdicts_integerou_v1/README.md`.

Results reported by the local agent (NOT yet pushed to this branch). **Label tier = "agent-gold"**
(two Opus raters blind-score independently, Sonnet adjudicates disagreements) — this is NOT the
non-LLM gold the runbooks require. To become true GOLD, the VULN samples need **human review**.

## Adjudicated results (family = distinct source file)
| worklist | rows | no source on machine | excluded (protected/D3/near-dup) | adjudicated | VULN | SAFE | unsure |
|---|---:|---:|---:|---:|---|---|---:|
| CTU | 609 | 363 | 113 | 130 | 20 fn / **7 family** | 88 fn / 40 family | 22 |
| DoSGas | 936 | 832 | 57 | 4 | **1** | 0 | 3 |
| Timestamp-neg | 1192 | 264 | 249 | 150 (sample) | 1 | **146 fn / 133 family** | 3 |
| AC-pos | 500 | 97 | 136 | 150 (sample) | **57 fn / 54 family** | 88 | 5 |

## What this means per class
- **Timestamp — SOLVED (negatives).** Cloud candidate pool measured **97% precise** (146/150),
  higher than the ~70% cloud estimate. The 529 clean un-adjudicated rows are usable as **SILVER
  negatives at weight ~0.97**. The NEG-STARVED flag is cleared — FP/PPV can now be estimated.
- **AccessControl — +54 positive families.** AC-pos pool measured **38%** (57/150, ≈ cloud's
  ~30%). Take only the adjudicated-VULN → **+54 positive families**. AC positives now ≈ 53 CGT +
  54 = ~107 (agent-gold). **FORGE-AC confirmed 0.03 — not a source.**
- **CTU — still extremely thin: 7 positive families.** Cloud's ADJUDICATE_POS rows were only
  6/17 真 VULN; all 20 VULN functions collapse to **7 CGT contracts**. Far below the 299/528
  blind alert-family cert threshold.
- **DoSGas — thinnest: 1 positive family.** The 331 Gas Gauge runtime witnesses fell into "no
  source on machine" (GPL provenance+hash, source not materialized) so they could not be
  adjudicated — the DoSGas backbone did not survive. 1 clean positive.

## Strategic consequence (honest)
- **CTU (7) and DoSGas (1) cannot be certified at 98/99%** — 299/528 clean alert-families is
  impossible at this support. They MUST run **precision-coverage with abstention** (high
  threshold, low/zero coverage, report coverage honestly) or be **out of scope** for the 99%
  claim. No 99% PPV is supported for these two.
- **Timestamp** is now viable (negatives recovered). **AccessControl** improved to ~107 agent-gold
  positives but is still thin → precision-coverage likely.
- The 6 fuller classes (IntegerOU, UnusedReturn, DoS, TOD, Reentrancy — + Timestamp now) are
  where a high-precision claim is realistic, subject to the CGT exclusions (SBcurated 126 /
  SolidiFI 343 / D3-dup) already recorded.

## Path from agent-gold → true GOLD (small, tractable)
The positive sets are now tiny enough for **human review**: CTU 20 fn (7 contracts) + DoSGas 1 +
AC 57 fn (54 families) ≈ ~80 functions. CGT source IS present on cloud (`ext_raw/cgt/source`), so
once the local agent **pushes the decisions files with the VULN uids/addresses**, cloud can
materialize exactly those contracts into a human-review packet. That human pass is what promotes
them to real GOLD.

## UPDATE 2026-12-21 — DoSGas backbone RECOVERED on cloud
The "DoSGas = 1" result was a **machine artifact, not a data limit**: the 331 Gas Gauge runtime
out-of-gas witnesses fell into "no source on machine" locally. **Cloud has the Gas Gauge source**
(`ext_raw/gasgauge/Benchmark/loops` + `contracts`, GPL-3.0) and `build_review_packet.py --gasgauge`
resolves **331/331** addresses to source (all contain loops). So DoSGas positive support is
**331 runtime-witnessed families (GOLD-RUNTIME)**, not 1 — the strongest evidence tier (fuzzer
actually triggered out-of-gas; an execution proof, stronger than eyeball). Human spot-check a
sample to confirm the witness, then promote to GOLD-RUNTIME. Plus CGT swc=128: 15 VULN (11 "DOS by
gaslimit" are the clean DoSGas; 4 "Nest Call"/generic → DoSGas-vs-DoS review). GPL source is NOT
committed — review packets delivered out-of-band; verdict sheets (metadata) are on the branch.

This reopens DoSGas as **certifiable-track** (331 ≳ the 299 pointwise threshold, though still below
528 family-wise) — re-evaluate whether DoSGas must abstain once the Gas Gauge witnesses are
spot-checked and deduped vs protected/holdout.

## Also recorded
CGT exclusions applied locally: 126 SmartBugs-curated (protected), 343 SolidiFI (synthetic), D3
(holdout) matches. Everything above is pre-human-review agent-gold; nothing here is a 99% claim.
