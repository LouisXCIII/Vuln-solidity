# Gold status after CVE ingest + re-tier — 2026-12-16

Total manifest rows: 13227 (unchanged; CVE 491 all ingested).

## Quality tiers (label provenance)
| tier | rows | meaning |
|---|---|---|
| exploit PoC runs | 273 | DeFiHackLabs — strongest gold (positive + class via exploit) |
| human/patch confirmed | 138 | CoinFabrik fix-pairs + Proof-of-Patch + CVE manual_decision |
| **CVE positive, class machine** | **457** | human CVE attests the vuln; CL10 by automatic_rule → needs human class-adjudication (see holdout_v1/adjudication_cve_v1) |
| audit firm (MSC) | 2910 | Solodit audits (1972 vuln + 938 verified-negative) |
| classifier class (Code4rena) | 9449 | weakest labels; train/recall only |

## Class-confirmed gold FAMILIES (what the precision LCB consumes): 103
AccessControl 36, Reentrancy 35, CallToUnknown 12, IntegerOU 8, DoS 5, TOD 4,
UnusedReturn 2, DoSGas 1. Need 149/class (183 Bonferroni ≥2 classes). **Unchanged by
this CVE ingest** — no new human class-gold was available (only 34 CVE manual_decisions,
already counted).

## What this step delivered
- All 491 CVE ingested; 457 re-tiered to T1.5-CVE-POSITIVE / positive_class_uncertain
  (honestly above generic uncertain and above Code4rena: positivity is human-attested).
- Blind human-adjudication packets built for all 457 (25 bottleneck-candidates first).
- Honest finding: CVE cannot meaningfully raise bottleneck-class gold (its automatic
  positives are ~432 old IntegerOU). The gold bottleneck in Reentrancy/AC/TOD/UR stands.
