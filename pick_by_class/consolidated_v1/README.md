# consolidated_v1 — candidate corpus (merge manifest) — v2 (6 sources)

**Status: CANDIDATE corpus for TRAIN / RECALL / CHALLENGE and candidate-generation.
NOT a precision/PPV holdout. It does not and cannot certify 98–99% precision.**

This directory is a *manifest*, not a redistribution of third-party source. Each
row carries provenance (repo/commit/path/fn/span) + content hashes so the formal
machine re-materialises the exact text locally. No third-party source is committed
(licenses mixed/unknown/third-party — see per-source table).

Built by `build_consolidated_v1.py`. Every row is `split="quarantine"`: it must be
de-duplicated against the protected/sealed sets by the formal machine before any
use. Nothing here is auto-promoted to train or eval.

## Sources merged (natural, function-level, human/exploit-labelled; NO synthetic)

| source | tier | rows | label basis | license | source committed? |
|---|---|---|---|---|---|
| DeFiHackLabs mech v2+v2b | T1-EXPLOIT | 273 | exploit PoC runs on-chain fork | DeFiHackLabs AGPL-3.0 (PoC); victim source public | no — provenance+span hash (273/273 resolved) |
| CVE-Smart-Contracts (Zenodo) | T1-FIX / T2-AUDIT | 491 | **human** SWC/CWE annotation + fn localization (56 formally adjudicated) | CC-BY-4.0 (annotations); contract source third-party | no — provenance+fn hash |
| CoinFabrik solidity-rnd @efd7094 | T1-FIX | 81 | audit finding + merged fix-pair | repo MIT; upstream mixed (BUSL-1.1/UNLICENSED) | no — provenance+fn hash |
| Proof-of-Patch | T1-FIX | 23 | human audit + merged patch | **no LICENSE file** | no — metadata only |
| Code4rena findings (Zenodo) | T2-AUDIT | 9449 | confirmed contest findings; **cl10 by CLASSIFIER (not human)** | Code4rena public repos; Zenodo deposit | no — provenance+snippet hash |
| MSC vuln+verified functions | T2-AUDIT | 2910 | audit firms via Solodit | MIT | function text in CSV (MIT) |

Total rows: **13 227**. Internal abstract-hash duplicate copies disabled: **3 079**.
Distinct families: **4 539**.

## Label-state

- `confirmed` 131 — exploit-run, merged-patch, or human-adjudicated SWC/CWE decision.
- `uncertain` 11 954 — audit-positive or classifier-labelled; class/DEF needs human review.
- `excluded` 204 — out-of-detector-scope (OtherLogic exploits, CoinFabrik OUT_OF_SCOPE).
- `negative_candidate` 938 — MSC audit-verified non-vulnerable functions (train balance only).

## Two different deliverables, measured separately

### A. TRAIN / RECALL candidates (large — this is the real ingest win)

Rows usable (subject to protected-set dedup) to train the model and raise detector recall:

| class | train candidates |
|---|---|
| OtherLogic | 7379 |
| DoS | 617 |
| AccessControl | 529 |
| IntegerOU | 494 |
| TOD | 417 |
| Reentrancy | 248 |
| Timestamp | 148 |
| UnusedReturn | 28 |
| CallToUnknown | 12 |

### B. CONFIRMED positive FAMILIES (exploit/human-verified — the precision-relevant count)

| class | confirmed families | needed @0FP for 95% CP LCB ≥.98 | gap | from |
|---|---|---|---|---|
| AccessControl | 36 | 149 | 113 | cve, dfhl, pop |
| Reentrancy | 35 | 149 | 114 | dfhl, pop |
| CallToUnknown | 12 | 149 | 137 | cve, dfhl |
| IntegerOU | 8 | 149 | 141 | cve, dfhl |
| DoS | 5 | 149 | 144 | cve, dfhl, pop |
| TOD | 4 | 149 | 145 | cve, dfhl |
| UnusedReturn | 2 | 149 | 147 | pop |
| DoSGas | 1 | 149 | 148 | cve |
| **total** | **103** | — | — | — |

**Key result:** adding 2 large audit corpora (c4 9449 + CVE 491) multiplied TRAIN
candidates ~4× but raised CONFIRMED families only +14. That is the structural
truth: positive audit corpora grow recall/training, not the exploit/human-verified
family count that a precision lower bound consumes. No class reaches 149 (183/class
for simultaneous UR+TOD under Bonferroni α=.025). And a precision estimate also
needs the FP side (prevalence negatives + blind adjudication), which no positive
corpus can supply.

## What IS proven vs NOT proven

- **Proven / usable now:** a provenance+hash-stamped, license-audited, CL10-mapped,
  family-deduped pool → trains the model and raises recall; 103 exploit/human
  families seed challenge/candidate generation.
- **NOT proven:** nothing here measures precision/PPV. No row is evidence of 98–99%.

## The only route to a defensible 98% claim (track B — next)

Pre-registered blind-adjudication holdout (`handoff_rule_audit_2026-12-16/PREREG_modern_holdout_v8_DRAFT.md`):
1. Freeze an operating point for UR and TOD BEFORE looking at the holdout.
2. Keep ALL mined rows here OUT of the holdout.
3. Sample ALERT and NON-ALERT from a defined population at natural prevalence.
4. Adjudicate blind by independent humans (non-LLM gold).
5. Report precision + one-sided CP lower bound + coverage/deployability.
6. Size: 149 alert-families/class @0FP (single class); 183/class for UR+TOD together.

## Build / reproduce

```bash
python3 -I pick_by_class/consolidated_v1/build_consolidated_v1.py pick_by_class/consolidated_v1
```

Re-materialising third-party source (local only, NOT committed):
- DeFiHackLabs: `/home/user/dfhl_sources{,_sfy,_px}/<chain>_<victim>/...` at span.
- CVE: `cve_smart_contracts_zenodo/.../data/contract_sources/<CVE>.sol` at localization span.
- CoinFabrik: clone `github.com/CoinFabrik/solidity-rnd@efd7094`.
- Code4rena: contest repos under `github.com/code-423n4/<findings_repo>` (per-contest license).
- MSC: HF `db-vulnerable.csv` / `db-verified.csv` (`function` column), MIT.
- Proof-of-Patch: BLOCKED — no LICENSE; resolve before materialising.

## Still-pending inputs

- ScBENCH — downloaded (MIT) but **NOT ingested**: its `Etherscan/<Class>*<flag>*<addr>.json`
  contracts look like the classic class-labelled set and likely OVERLAP the protected
  `SmartBugs-curated` eval set. Flagged for a mandatory overlap check before any use.
- CVE records beyond the 56 formal decisions remain `uncertain` until adjudicated.

## Track B — precision holdout

See `../holdout_v1/` (PREREG + self-tested CP-LCB toolkit): the instrument that turns
a frozen operating point + independent blind human adjudications into a precision
lower bound. consolidated_v1 feeds its `dedup_guard` as the ban-list (holdout must be
disjoint from every mined family here).
