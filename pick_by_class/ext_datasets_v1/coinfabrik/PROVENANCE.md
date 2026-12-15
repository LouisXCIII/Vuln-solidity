# CoinFabrik solidity-rnd — provenance & license audit (cloud session, 2026-12-15)

- Source repo: https://github.com/CoinFabrik/solidity-rnd
- Pinned commit: `efd709441987a28bd7220d79b2d872f8c7cfa8d9` (2024-12-16, depth-1 clone)
- Repo LICENSE: **MIT** (c) 2024 CoinFabrik — covers CoinFabrik's own files (logic.json, generic.json, scripts) and this derived metadata.
- logic.json sha256: `06b9b08577d1712307b3b15479455b561d3c67800f12bfbe2ac8001efc7abb0d`
- generic.json sha256: `85fb1d46e41c00d5aab3c93b6bcd7af6204eedf933aeefd73e653049960512a3`

## What is committed here
Only CoinFabrik-derived metadata + our derived labels/hashes/provenance. **No third-party contract source is copied into the repo.**

## Redistribution blocker (why third-party source is NOT ingested)
The audited projects under each `*00/vulnerable/` and `*00/patched/` carry their OWN licenses, mixed and partly non-redistributable:
- SPDX headers across the .sol sources (counts): MIT=738 BUSL-1.1=243 BSD-3-Clause=52 Apache-2.0=50 AGPL-3.0-only=50 GPL-3.0-or-later=21 UNLICENSED=12 GPL-3.0=6 AGPL-3.0-or-later=4 GPL-3.0-only=2 CC0-1.0=2 BSD-4-Clause=2 
- Includes **BUSL-1.1** and **UNLICENSED** → not freely redistributable. Per-project LICENSE files exist only for Dexalot, farcana, neptune, sha2-funnel, venusProtocol.
Therefore the function source is NOT bundled. Whoever has rights fetches it from the pinned commit; we ship exact + abstract function hashes so the formal machine can dedup without the source.

## Counts (kept vs set-aside)
- logic.json entries: 81 (audit findings).
- With full function localization (file + function + line span + patched counterpart): **19 fix-pairs**.
- DEF-CL10 usable positives (full + mapped to a CL10 class, before status review): AccessControl 8, IntegerOU 5, DoS 1 (TOD/OtherLogic excluded).
- After derived_status review: **1 TARGET_MATCH (candidate, train_eligible=false until dedup + human adjudication; rule-agreement is not gold)**, 5 OUT_OF_SCOPE_ADMIN_RISK, 75 NEEDS_HUMAN_REVIEW.
- Overlap vs project train (hashes_v1) and protected sets: **UNKNOWN** — those manifests are not in this container; fn hashes are provided for the formal machine to run the check.

## Fields in labels_manifest.json
Raw (immutable, from CoinFabrik): title, audit, raw_class (vulnerability_class), subclass, vulnerable_functions, lines.
Derived (ours): cl10 (rule map), def_cl10, derived_status {TARGET_MATCH | OUT_OF_SCOPE_ADMIN_RISK | NEEDS_HUMAN_REVIEW}, derived_evidence, derived_train_eligible, tier, loc, provenance, fn_exact_hash, fn_abstract_hash, vulnerable_sha256, patched_sha256.
No finding description text is copied (avoid copyrighted body text).
