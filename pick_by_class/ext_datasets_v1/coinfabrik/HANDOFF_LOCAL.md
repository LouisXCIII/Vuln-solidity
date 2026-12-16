# Handoff to the local training agent — CoinFabrik solidity-rnd (2026-12-15)

## Headline: nothing here is trainable yet. CoinFabrik yields **0 train-eligible rows** right now.
This container cannot train (no torch/GPU, and trainset_v1/splits are absent — only a 132-row fixture). So the data work is
handed to the local/formal agent via this branch. But the honest status is that **no positive from CoinFabrik may enter training
until the gates below pass**. Do NOT train on these rows as positives as-is.

## What is in the bundle (metadata only; no third-party source — upstream licenses mixed, incl. BUSL-1.1 / UNLICENSED)
- `labels_manifest.json` — 81 findings, raw fields immutable; derived: cl10, derived_status, derived_evidence,
  derived_train_eligible (all false), resolved_lines (function-name localization), lines_reliable, fn_exact_hash/fn_abstract_hash.
- `smoke_results.json`, `case_FunnelFactory_reentrancy.json`, `PROVENANCE.md`, `README.md`.

## Status counts
- 1 TARGET_MATCH (idx17) — CANDIDATE only, train_eligible=false: the project rule (DF_UNAUTH_PAYOUT) fired, which is NOT independent
  gold; overlap UNKNOWN; no human adjudication.
- 5 OUT_OF_SCOPE_ADMIN_RISK — centralization (DEF excludes), code-proven owner/role guard.
- 75 NEEDS_HUMAN_REVIEW — includes all 5 IntegerOU and 1 DoS full fix-pairs, which read as **label-mismatch** (findings are
  logic/precision/inflation in >=0.8 checked code, not DEF wraps; DoS mechanism unconfirmable). Rules correctly abstain.

## Gates the local agent MUST clear before any CoinFabrik row is trained on
1. **Formal dedup** of the 19 `fn_exact_hash`/`fn_abstract_hash` against hashes_v1.tsv AND every protected set (pairs_v3
   val/test/sealed, sealed_test_v2 incl. DAppSCAN, SCRUBD, Salzano, SmartBugs-curated, handlabel_slices*, independent_test,
   DHL>=2025). Drop any match. (Not possible in the cloud container — manifests absent.)
2. **Human adjudication** of idx17 (the lone TARGET_MATCH) and the 11 access-family NEEDS_HUMAN_REVIEW. Rule-agreement is not gold.
3. **Fix the 2 unreliable spans** (idx20, idx21: logic.json `lines` is audit-report numbering, past EOF). Use `resolved_lines`.
4. Only rows that are DEF-class, adjudicated VULN, dedup-clean, family-disjoint from eval may train. On current evidence that set
   is empty for CoinFabrik; expected best case is a few AccessControl missing-check positives after adjudication.

## Do not
- Do not train on NEEDS_HUMAN_REVIEW or OUT_OF_SCOPE_ADMIN_RISK rows.
- Do not treat the project rule firing (TARGET_MATCH) as a training label.
- Do not ingest third-party source from this bundle (not present; fetch from CoinFabrik commit efd7094 under its own licenses).
