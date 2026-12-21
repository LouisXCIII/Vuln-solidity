# Session summary — dataset → certifiable 98% (2026-12-21)

The one-stop summary of this cycle: where the dataset stands, the scope, the plan, and what is
left. Everything below is on branch `claude/confident-mendel-pqksv9`.

## The arc
Sourcing → honest scoping → roadmap → **witness-based gold**. The key method we proved: a label is
worth certifying when it carries a **witness** (runtime out-of-gas, on-chain exploitation, SMT
overflow proof, Foundry PoC), not an LLM/tool vote. That is how DoSGas went 1→331 and Reentrancy
went tight→solid this cycle.

## Final scorecard (gold = non-LLM/witness, family-counted)
Target: **98% family-wise**, Bonferroni over the claimed classes. Thresholds @0 FP:
K=6 **237** · K=7 **245** · K=10 263.

| class | gold | witness lever this cycle | scope |
|---|---|---|---|
| DoS | 344 | CGT property | ✅ certify-track |
| TOD | ~428 | CGT property (neg being unmasked) | ✅ certify-track |
| UnusedReturn | 311 | CGT property (needs own head) | ✅ certify-track |
| DoSGas | **331** | Gas Gauge runtime (recovered 1→331) | ✅ certify-track (needs head + neg) |
| Reentrancy | **~345** | **ScBench 95 on-chain + 90 SAFE delivered** | ✅ **solid** (was tight) |
| IntegerOU | ~89 → ? | **SMT pipeline (Mythril) → local**, + 485 CVE | ⚠️ conditional on SMT witnesses |
| CallToUnknown | local 1,696 agent-gold | clone-dedup + review + PoC recipe | ⚠️ candidate (fragile) |
| AccessControl | ~124 | **CVE-AC 13 GOLD + 17 SILVER delivered**; ASE-180 → local | ⚠️ precision-coverage likely |
| Timestamp | ~6 (neg solved 133+529) | SEU/Liu manual → local; no clean witness | ❌ precision-coverage |

**Expected landing:** ~5 solid (DoS, TOD, UnusedReturn, DoSGas, Reentrancy) + 2 conditional
(IntegerOU via SMT, CTU via clone-dedup) = **up to 7 at 98% family-wise**; AccessControl + Timestamp
precision-coverage with abstention. **99% across all 10 is NOT supported by public data** — this is
the honest ceiling, and the same for anyone.

## Plan to get there (roadmap 0→7, local executes)
0 push letter + retire release_v2 · 1 **remove CGT from train/val** (clone-closed, boilerplate
guards — CGT is the certification gold, ~1,401 train lines, negligible loss) · 2 **human review**
the packets → agent-gold to gold · 3 **CTU prep**: clone-dedup + drop ~3,000 mutants + add real CTU
to val (was 0) + unmask TOD negatives · 4 **holdout spec** pre-registered (CGT + Gas Gauge + ~20%
real CTU, family-disjoint) · 5 rebuild train+holdout via the **same corpus pipeline** (pilot first)
· 5b **split heads** DoSGas≠DoS, UncheckedCall≠UR · 6 train + thresholds on calibration/LTT · 7
**one blind holdout pass @0 FP** = the verdict.

## Human review (yours) — promotes agent-gold → cert gold
Packets delivered: CTU-vs-AC 27, DoSGas Gas Gauge 331 (spot-check 25), DoSGas CGT swc=128 15,
CVE-IntegerOU sample. Fill the `*.verdicts.jsonl`. Only human review makes agent-gold usable for
certification.

## Witness-lever handoffs (local runs with its compute/time)
`HANDOFF_SMT_witness_integerou.md` (Mythril ≥300s, sharded) · `HANDOFF_reentrancy_witness.md`
(ScBench done; RSD/Aggregated/SCRUBD/PoC to fetch) · `HANDOFF_accesscontrol_witness.md` (ASE-180 +
HF-18 + PoC) · `HANDOFF_callto_unknown_witness.md` (clone-dedup + PoC recipe) ·
`HANDOFF_timestamp_witness.md` (SEU/Liu + value-gating filter).
Cloud delivered actual gold where it could: **Reentrancy ScBench 95+90, AccessControl CVE-AC 13+17,
IntegerOU CVE 485 materialized, DoSGas Gas Gauge 331 recovered, Timestamp negatives 133+529.**

## Open blockers before certification
1. Human review the packets (yours). 2. Local: CGT-out-of-train, CTU clone-dedup + de-mutant + val,
head split, holdout spec, rebuild, train. 3. SMT run (IntegerOU), dataset fetches (ASE/SEU/RSD).
4. Dedup every gold vs protected + holdout + CVE-holdout. 5. The single blind-holdout pass.

## Honest bottom line
The dataset is **not** "99% on 10 classes" and never could be from public data. It **is** on a
credible path to **98% family-wise on ~7 classes + precision-coverage on AccessControl/Timestamp**,
with every class made ready and every label route witnessed where a witness exists. The number
becomes real only at Phase 7 (the blind holdout). That is a strong, defensible result — not a
failure.
