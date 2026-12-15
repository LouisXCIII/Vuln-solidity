# CoinFabrik solidity-rnd — ingested metadata (not a training dataset)

Audit of CoinFabrik's solidity-rnd as a candidate natural, function-level, audit-labeled source. See PROVENANCE.md for repo/commit/license.

- `labels_manifest.json` — one row per logic.json finding; raw CoinFabrik fields kept immutable, our derived class/status added separately. No third-party source, no finding descriptions.
- `smoke_results.json` — anchor-rule fire/miss on the 19 full fix-pairs (environment runs rules only; neural train is NOT runnable here: no torch/GPU/trainset).
- `case_FunnelFactory_reentrancy.json` — worked root-cause case (pattern-based audit Reentrancy vs executable exploit).

Status summary: 1 TARGET_MATCH (CANDIDATE, not yet trainable: the project rule fired, which is not independent gold; overlap vs train/protected UNKNOWN; no human adjudication), 5 OUT_OF_SCOPE_ADMIN_RISK (centralization, code-proven guard), 75 NEEDS_HUMAN_REVIEW (not SAFE, not train). Overlap vs train/protected = UNKNOWN here.
