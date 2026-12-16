# consolidated_v1 — candidate corpus (merge manifest)

**Status: CANDIDATE corpus for TRAIN / RECALL / CHALLENGE and candidate-generation.
NOT a precision/PPV holdout. It does not and cannot certify 98–99% precision.**

This directory is a *manifest*, not a redistribution of third-party source. Each
row carries provenance (repo/commit/path/fn/span) + content hashes so the formal
machine can re-materialise the exact text locally. No third-party source is
committed here (licenses mixed/unknown — see per-source table).

Built by `build_consolidated_v1.py`. Every row is `split="quarantine"`: it must be
de-duplicated against the protected/sealed sets by the formal machine before any
use. Nothing here is auto-promoted to train or eval.

## What this merges (in-hand natural sources; NO LLM-gold, NO synthetic)

| source | tier | rows | label basis | license | source committed? |
|---|---|---|---|---|---|
| DeFiHackLabs mech v2+v2b | T1-EXPLOIT | 273 | exploit PoC runs on-chain fork | DeFiHackLabs AGPL-3.0 (PoC); victim source public on-chain | no — provenance+span hash only (273/273 resolved locally) |
| CoinFabrik solidity-rnd @efd7094 | T1-FIX | 81 | audit finding + merged fix-pair | repo MIT; **upstream audited sources mixed (BUSL-1.1/UNLICENSED)** | no — provenance+fn hash only |
| Proof-of-Patch | T1-FIX | 23 | human audit + merged patch (12 w/ PoC, 21 solodit) | **no LICENSE file** | no — metadata only (no hash, cannot materialise) |
| MSC vuln+verified functions | T2-AUDIT | 2910 | audit firms (Codehawks/ConsenSys/Cyfrin/Sherlock/Trust) via Solodit | MIT | text is in the HF CSV (MIT) — hashed, re-materialisable |

Total rows: **3287**. Internal abstract-hash duplicates flagged (train/eval
disabled on the dup copy): **618**. Distinct families: **2678**.

## Label-state

- `confirmed` 97 — exploit-run or merged-patch verified (T1).
- `uncertain` 2048 — audit-positive, class/DEF label needs human adjudication.
- `excluded` 204 — out-of-detector-scope (OtherLogic exploits, CoinFabrik OUT_OF_SCOPE_ADMIN_RISK).
- `negative_candidate` 938 — MSC audit-verified non-vulnerable functions (train balance only).

## The headline number (why this is NOT a 98% proof)

Strongest tier: **exploit/patch-verified detector-class positive FAMILIES**:

| class | confirmed families | needed @0FP for 95% CP LCB ≥.98 | gap |
|---|---|---|---|
| Reentrancy | 35 | 149 | 114 |
| AccessControl | 31 | 149 | 118 |
| CallToUnknown | 11 | 149 | 138 |
| DoS | 4 | 149 | 145 |
| IntegerOU | 3 | 149 | 146 |
| TOD | 3 | 149 | 146 |
| UnusedReturn | 2 | 149 | 147 |
| **total** | **89** | — | — |

Even the two largest classes hold <1/4 of the families a single-class 95%
one-sided Clopper–Pearson lower bound ≥.98 at **zero** false positives requires
(149; or 183/class for simultaneous UR+TOD under Bonferroni α=.025). And these
are **positives only** — a precision estimate also needs the FP side, which this
corpus structurally cannot provide (no prevalence-representative negatives, no
blind independent adjudication).

## What IS proven vs NOT proven

- **Proven / usable now:** a provenance+hash-stamped, license-audited, CL10-mapped,
  family-deduped pool of 89 exploit/patch-verified positive families + ~2k audit
  positives + 938 verified negatives → directly feeds detector **recall**, model
  **training** (after protected-set dedup), and **challenge/candidate** generation.
- **NOT proven:** nothing here measures precision/PPV. No row may be quoted as
  evidence of 98–99% precision.

## The only route to a defensible 98% claim

Pre-registered blind-adjudication holdout (see
`handoff_rule_audit_2026-12-16/PREREG_modern_holdout_v8_DRAFT.md`):
1. Freeze an operating point for UR and TOD **before** looking at the holdout.
2. Keep **all** mined rows here OUT of the holdout.
3. Sample ALERT and NON-ALERT from a defined population at natural prevalence.
4. Adjudicate blind by independent humans (non-LLM gold).
5. Report precision + one-sided CP lower bound + coverage/deployability.
6. Sample size: 149 alert-families/class @0FP for one class; 183/class for UR+TOD together.

## Build / reproduce

```bash
python3 -I pick_by_class/consolidated_v1/build_consolidated_v1.py pick_by_class/consolidated_v1
```

Re-materialising third-party source (local only, not committed):
- DeFiHackLabs: `/home/user/dfhl_sources{,_sfy,_px}/<chain>_<victim>/...` at the span.
- CoinFabrik: clone `github.com/CoinFabrik/solidity-rnd@efd7094`.
- MSC: HF `db-vulnerable.csv` / `db-verified.csv` (`function` column), MIT.
- Proof-of-Patch: BLOCKED — no LICENSE; resolve license before materialising.

## Pending inputs (not yet normalised; listed for completeness)

- Code4rena findings (`c4_findings_zenodo/findings_classified.parquet`) — needs pyarrow.
- CVE-Smart-Contracts (Zenodo zip) — needs unzip + CL10 map.
- ScBENCH — not downloaded.

These are additional **positive families** → raise the confirmed-family counts
toward 149/183, but remain train/recall inputs, never PPV.
