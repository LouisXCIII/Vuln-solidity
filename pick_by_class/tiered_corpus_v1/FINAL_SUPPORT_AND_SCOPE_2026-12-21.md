# Final per-class support + scope recommendation — 2026-12-21

> **Corrected 2026-12-22.** The 342 DoSGas positives are 128 independent clusters at most, 10 by AI verdicts under the runbook
> rule. The counts below are labelled families, not independent clusters or
> alerts, so their "PASS" / "certify-track" marks do not hold. Recount: `../ai_verdicts_integerou_v1/README.md`.

Consolidates the whole sourcing/adjudication effort. **These are TRAIN/GOLD support numbers (a
necessary condition), NOT a precision result.** Actual certification is the blind-holdout
alert-family count at 0 FP, run once by the local agent. Certification thresholds (one-sided
95% Clopper–Pearson LCB, 0 FP):

| target | pointwise (α=.05) | family-wise K=6 | family-wise K=8 | family-wise K=10 |
|---|---:|---:|---:|---:|
| 99% | 299 | 477 | 505 | 528 |
| 98% | 149 | **237** | 252 | 263 |

## CHOSEN TARGET (2026-12-21): 98% family-wise for the certify-track group
Family = the **6 certify-track classes** → Bonferroni α = .05/6 → **237 clean alert-families per
class at 0 FP**. (CallToUnknown abstains = out of the family; AccessControl/Timestamp run
precision-coverage separately — if they later join the simultaneous claim, K=8 → 252.)

| certify-track class | GOLD support | vs 237 |
|---|---:|---|
| DoS | 344 | **PASS** |
| TOD | 428 (≈428 dedup) | **PASS** |
| UnusedReturn | 311 | **PASS** |
| DoSGas | 342 (331 runtime + 11) | **PASS** (positives; negatives thin — see blockers) |
| Reentrancy | 257 | **PASS** (comfortable at 98%; was tight at 99%) |
| IntegerOU | GOLD ~89 CGT-exploitable + 5 CVE-manual ≈ **94 SHORT**; +480 SILVER-CVE-rule | **needs adjudication to reach 237** |

**One gap to close — CVE did NOT auto-fix it (corrected 2026-12-21).** The CVE-Smart-Contracts
SWC-101 set was materialized (`ENRICH_cve_integerou_manifest.jsonl`, 485 rows, source resolved):
but **480/485 are `automatic_rule` SWC-mapped (SILVER-CVE-rule), only 5 `manual_decision`
(GOLD-CVE)**. They are real CVEs (strong signal) but not non-LLM gold by the runbook. So:
- IntegerOU **GOLD** = ~89 CGT-exploitable + 5 CVE-manual ≈ **94 → still SHORT of 237**.
- The **480 SILVER-CVE-rule** are the best promotion candidates (real integer-overflow CVEs,
  mostly the 2018 batchOverflow era): a human/exploit **spot-check** can lift IntegerOU over 237.
IntegerOU therefore needs an adjudication pass like the rare classes — it is NOT an automatic
PASS. Labels CC-BY-4.0; source third-party → provenance+hash only, packet delivered out-of-band.

GOLD tiers: **CGT property-verified** and **Gas Gauge runtime-witness** are non-LLM gold.
"agent-gold" (2 Opus blind + Sonnet) needs human review before counting as cert gold.
All CGT counts are **upper bounds** pending the local exclusions (126 SBcurated + 343 SolidiFI +
168 func-dup-protected + 369 D3-near-dup).

## Per-class support
| class | GOLD+ positives (non-LLM / runtime) | exploitable caveat | GOLD− negatives | weak-bulk (weight cap) | vs 299/528 | scope |
|---|---|---|---|---|---|---|
| **DoS** | CGT 344 | — | CGT 1308 | forge1739+scrawld1959 ≤0.1 | 344 > 299 | **certify-track** |
| **TOD** | CGT 476 (≈428 dedup) | — | CGT 700 (≈628) | scrawld804 ≤0.3 | 428 > 299 | **certify-track** |
| **UnusedReturn** | CGT 311 | — | CGT 1359 | forge3784 ≤0.1 | 311 > 299 | **certify-track** |
| **DoSGas** | **Gas Gauge 331 runtime** + CGT 11 gas-limit | runtime-proven | CGT 16 (**thin**) | sbwild11505 etc | 342 > 299, < 528 | **certify-track** (pointwise); needs negatives + spot-check |
| **IntegerOU** | GOLD ~89 CGT-exploit + 5 CVE-manual ≈ **94**; +480 SILVER-CVE-rule | ~12% exploitable | CGT 327 | forge3233+scrawld6414 ≤0.1 | 94 < 237 (needs adjudication) | **certify-track** after promoting CVE-rule pool |
| **Reentrancy** | CGT 257 | — | CGT 1516 | scrawld3326 ≤0.3 | 257 < 299 (tight) | **certify-track** (98% safe; 99% tight) |
| **AccessControl** | CGT 53 + 54 agent-gold = **107** | FORGE dead (0.03) | CGT 1600 | — | 107 < 299 | **precision-coverage / abstain** |
| **Timestamp** | CGT 120 ×~5% ≈ **6** | ~5% exploitable | mined **133 + 529@0.97** (fixed) | scrawld1638 ≤0.1 | pos ≪ 299 | **precision-coverage** (pos-starved) |
| **CallToUnknown** | **7** (agent-gold, from 7 CGT) | — | CGT 6 + adjudicated | — | 7 ≪ 299 | **ABSTAIN / out-of-scope for 99%** |

## Scope recommendation for the 98/99% claim
- **Certifiable-track (6):** DoS, TOD, UnusedReturn, DoSGas, IntegerOU (after exploitability
  filter), Reentrancy (99% tight → 98% comfortable). These have ≥~300 non-LLM-gold positives OR
  runtime witnesses, and abundant verified negatives — a 99% pointwise claim is feasible if the
  holdout yields ≥299 clean alert-families; family-wise 99% (528) is harder, fall to 98% (263) if
  needed.
- **Precision-coverage with abstention (2):** AccessControl (~107 real positives, FORGE unusable)
  and Timestamp (negatives fixed but exploitable-positives ~6). Run high-threshold, low-coverage,
  abstain on the rest; report coverage honestly, no blanket 99% PPV.
- **Abstain / out of 99% scope (1):** CallToUnknown — 7 positive families cannot reach 299/528.
  Either abstain entirely or drop from the 99% claim; the public data simply does not exist.

### Honest headline
**A 99% precision claim across all 10 classes is NOT supported by public data.** The defensible
claim is **99% (or 98% family-wise) on ~6 data-rich classes, precision-coverage with abstention
on AccessControl + Timestamp, and abstention on CallToUnknown.** DoSGas moved from "abstain" to
certify-track this week only because the 331 Gas Gauge runtime witnesses were recovered on cloud.

## Open blockers before any certification
1. **DoSGas negatives are thin (CGT 16)** — mine/adjudicate verified bounded-loop negatives, else
   FP/PPV for DoSGas can't be estimated even with 331 positives.
2. **Gas Gauge 331 + all GOLD** must be family-deduped vs **protected + holdout** (local-only;
   cloud has no protected list) before counting.
3. **agent-gold → GOLD**: human-review the sent packets (CTU 27, DoSGas CGT 15 + Gas Gauge 25
   spot-check) and the AC 54 (needs the local decisions file, not yet reachable here).
4. The real certification is the **blind holdout pass**, run once by the local agent; this table
   only says which classes *can* get there.
