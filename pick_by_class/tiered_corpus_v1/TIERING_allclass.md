# All-class tiering backbone — 2026-12-17 (after local triage f2ba35f)

Control sheet: **`ADJUDICATE_allclass_worklist.jsonl`** (24 rows). This pins the per-class
**GOLD backbone** from the one property-verified source (CGT), applies the local-measured
corrections, and points the two scarce classes to their dedicated worklists. These are
**quality** counts (property-verified), not the earlier raw row totals (213k IntegerOU etc.),
which are mostly weak tool labels.

## GOLD backbone per class (CGT property-verified, swc-112→CTU & swc-128→DoSGas pulled out)
| class | GOLD pos (VULN) | GOLD neg (SAFE) | disposition |
|---|---:|---:|---|
| IntegerOU | 741 | 327 | **SILVER ×0.12** (local: ~12% exploitable); negatives stay GOLD |
| UnusedReturn | 311 | 1359 | GOLD |
| DoS | 344 | 1308 | GOLD |
| Timestamp | 120 | **1** | **SILVER ×0.05** (local: ~5% exploitable) + **NEG-STARVED** |
| TOD | 476 | 700 | GOLD (≈428/628 after fp_sol dedup) |
| AccessControl | **53** | 1600 | GOLD but **POS-THIN** |
| Reentrancy | 257 | 1516 | GOLD |
| CallToUnknown | 27 | 6 | → `ADJUDICATE_ctu_worklist.jsonl` (reconcile vs AC) |
| DoSGas | 15 | 16 | → `ADJUDICATE_dosgas_worklist.jsonl` (+331 Gas Gauge runtime) |

Negatives are an **exact subset of CGT** via NEG_controls (do not double-count). OtherLogic
(1224/1537) is outside CL10 — not a training target.

## Two structural flags that gate certification
- **Timestamp NEG-STARVED**: only **1** verified-SAFE negative. PPV/FP cannot be estimated for
  this class from GOLD alone. Must mine/adjudicate verified-SAFE timestamp contracts
  (uses `block.timestamp` but not in a security-relevant way) before any Timestamp PPV claim.
- **AccessControl POS-THIN**: only **53** verified-VULN positives (ACToolBench 94 excluded =
  sealed_test). **FORGE-AC is dead for positives — local measured precision 0.03** (do NOT
  sample FORGE for AC; retracts the earlier suggestion). Only viable paths: adjudicate the ~500
  cloud-mined AC candidates (`ENRICH_accesscontrol_pos_candidates.jsonl`, ~25–35% → ~150 real)
  + the CGT 53 VULN. AC-positive is now a genuine scarcity alongside CallToUnknown.

## Local-authoritative CGT exclusions (2026-12-18, cannot be reproduced cloud-side)
The committed `GOLD_cgt_manifest` has no SolidiFI/SBcurated marker in its fields, so these are
agent-local file-level findings against the protected lists; the per-class GOLD backbone below is
an **upper bound pending their removal**:
- **126 SBcurated** (SmartBugs-curated = protected set) → exclude (leakage).
- **343 SolidiFI** (artificially injected bugs) → exclude (no synthetic in train/gold).
- **168** contracts function-duplicate with the protected set → dedup out.
- **369** contracts near-dup with D3 → dedup out.
These overlap unknown CL10 classes, so every CGT count below shrinks once removed; re-report
support after the removal.

## Weak-bulk pools per class (tool/LLM label only — NOT positive until mechanism-confirmed)
| class | weak sources (count, weight cap) |
|---|---|
| IntegerOU | forge 3233 (≤0.1), scrawld 6414 (≤0.1) |
| UnusedReturn | forge 3784 (≤0.1) |
| DoS | forge 1739 (≤0.1), scrawld 1959 (≤0.1) |
| Timestamp | forge 484, scrawld 1638, mined 1300 (≤0.05) |
| TOD | forge 162 (≤0.1), scrawld 804 (≤0.3) |
| AccessControl | forge 6124 (≤0.1), scrawld 189 (≤0.1) |
| Reentrancy | scrawld 3326 (≤0.3) |
Each: mechanism-filter → family-dedup → sample-adjudicate precision → promote only passers at
weight ≤ cap. FORGE is ≤0.1 everywhere (local-measured 3–19% accuracy). Tool silence ≠ SAFE.
(`SILVER_sbwild_manifest` 17,665 rows did not map to a CL10 name in this pass — reconcile its
label field before use.)

## Honest reading
The **quality** positive backbone is small for every class (hundreds, property-verified), not
the 10k–200k raw totals. The raw volume is weak and must earn its weight via mechanism-filter.
For certification the binding constraint is still the **blind holdout alert-count** (299 pointwise
/ 528 family-wise at 0 FP), which is separate from this train backbone. Timestamp (neg-starved)
and AccessControl (pos-thin) join CallToUnknown as the classes most at risk of failing coverage;
plan precision-coverage with abstention for all three.

## Guardrails (unchanged)
No holdout path opened; `split_assignment.jsonl` untouched. Dedup exact/normalized/addr/abstract
vs protected + release_v2 + holdout before any support count. Non-LLM for GOLD. No synthetic.
