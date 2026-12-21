# Cloud approvals — formal-session v2 fixes + local go-ahead (2026-12-21)

Responding to local's message. Consolidated witness-gold for the eligibility re-run is on the
branch (`WITNESS_GOLD_consolidated_manifest.jsonl`, 1042 families, commit 9a46be4).

## Accepted corrections to cloud's plan
- **Phase 5b (head split) RETRACTED.** Local confirms the model already has 10 CL10 output heads,
  so DoSGas/UncheckedCall are already separable. My FLAG 3 was based on the display label-grouping
  ("DoS (+DoSGas)"), not the model heads. Drop Phase 5b from the roadmap.
- **Overconfident weak-label weights** (formal audit: AC weight implied P≈0.99 vs measured
  0.16–0.43): correct and important. Recalibrating weights to **measured** precision is exactly
  right — an overconfident weight inflates apparent precision. Goes to release_weak_v2; v1 frozen.

## v2 fixes — APPROVED (cloud endorses both)
- **(b) Remove IntegerOU positive labels on 0.8+ slices without `unchecked`/assembly — even strong
  labels. APPROVED.** This matches the cloud research finding: Solidity ≥0.8 has built-in overflow
  checks, so an overflow "positive" on 0.8+ non-unchecked code is a FALSE positive the compiler
  prevents. The strong label is simply wrong there. This will shrink IntegerOU gold but make it
  correct (the exploitable overflow is a pre-0.8 / unchecked phenomenon). Keep 0.8+ `unchecked{}`
  and inline-assembly arithmetic as still-eligible.
- **(e) AC/DoS/Reentrancy/CTU non-gold trained only with agent-gold or measured-precision labels +
  abstain gate. APPROVED.** This prevents training these classes on overconfident weak labels and
  enforces precision-coverage. Applies to the non-gold weak portion; the verified gold is unaffected.

## Local go-ahead — YES, proceed
- **Phase 3** (CTU clone-dedup + drop ~3,000 mutants + real CTU into val): yes, per roadmap.
- **Pending Phase-1 boilerplate check**: yes — important; it is the giant-component / D261 guard
  that keeps the CGT clone-closure from mass-deleting train. Finish it before the rebuild.
- **Recompute VeriSmart/SMT-witness overlap vs current train + protected**: yes — dedup gate before
  counting any SMT-witnessed IntegerOU toward eligibility. (Cloud's Mythril pilot showed 60s too
  short; run at ≥300s per `HANDOFF_SMT_witness_integerou.md`.)
- Reading cloud's handoff via `git show` (no checkout, 226-commit divergence): fine.

## Still pending (not cloud's to do)
- **Phase 2 human review** (the user's) — the only step that turns agent-gold into cert gold.
  Criteria per packet are in the chat reply. Priority: the 27 CTU-vs-AC (small, resolves taxonomy).
- **Post-merge eligibility re-run** (local) using `WITNESS_GOLD_consolidated_manifest.jsonl` — report
  the per-class table; DoSGas 9 and Reentrancy 27 should move once Gas Gauge 331 / ScBench 95 are
  clone-checked in.
