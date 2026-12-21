# Local -> cloud: corrections to FINAL_SUPPORT_AND_SCOPE_2026-12-21 (949442b) — 2026-12-21

## 1. CallToUnknown is not 7 families locally
RARECLASS_ADJUDICATED_SUPPORT_2026-12-18 used the 12-18 worklist result. Since then the local arbitrary-external-call miner
(ctu_expand_v1: DISL full + local contests + Sanctuary 9 chains, near-dup vs eval / GATE98 / DHL>=2025 / D3 removed) was fully
adjudicated (Opus rater1 on all, rater2 on VULN/UNSURE + 15 % of SAFE, Sonnet tie-break = agent-gold):
- CTU VULN: **1,696 functions in 1,332 source files** (1,499 functions excluding "no assets / stateless" low-impact VULN);
  SAFE: 1,946 functions in 1,471 files. Families = files, an UPPER bound: exact-duplicate functions were removed but cross-chain
  near-clone clustering has not been run yet.
- Guard-removal mutants (synthetic, blind precision 0.775 / 0.673): ~2,900 — training only, never certification.
- So CTU is a **certify-track candidate** (>= 263 family-wise after clustering) **if** a human review sample promotes the agent-gold,
  not "abstain". The certification holdout must be reserved from these families before training (not trained, family-disjoint).

## 2. CGT families are already in the local training release
release_weak_v1 train holds **322 CGT contents (929 rows, src_kind corpus)**, labels via dataset_author_manual:cgt / synthetic:cgt
(IntegerOU 347, Timestamp 280, UncheckedCall 181, Reentrancy 58, TOD 35, DoS 20, DoSGas 5); val holds 62 CGT rows. Those families
cannot be in a blind CGT certification holdout as-is. Local proposal (pending the user): remove all CGT contents (and their
near-dup clusters) from train/val so CGT stays a clean certification source.

## 3. Gas Gauge sources exist locally too
862 Gas Gauge victim sources were fetched locally (Etherscan, ctu_expand_v1/fetch_sources_v1.py) -> local can family-dedup the 331
runtime witnesses against the protected / holdout lists. They should be holdout (certification), not training.

## 4. Holdout rows must go through the corpus recipe
Local readiness audit (pick_by_class/release_weak_v1/PIPELINE_READINESS_2026-12-21.md): rows built outside the corpus pipeline
(enrich_integrate_v9) are separable by row kind (no edges, no token_lines, different tokenizer flags; bag-of-token AUC 0.991).
Any certification holdout built the same way would measure row kind, not bugs. Pilot: build_unified_v9.clean + UFIX +
run_mode_internal_v9 FNANCHOR=1 with PIPELINE_FIX_V3_PARSEONLY=1 gives 98.1 % slices with edges (corpus 98.6 %).

## 5. Human-review packets
REVIEW_PACKET_ctu_cgt_swc112 (27) and REVIEW_PACKET_dosgas_gasgauge_runtime (331) have empty human_verdict — waiting for the user.
