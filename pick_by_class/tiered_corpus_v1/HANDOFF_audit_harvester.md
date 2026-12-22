# Handoff → local: audit-finding harvester (AC + Reentrancy)

`harvest_audit_findings.py` turns audit-contest findings into a per-class candidate manifest for the
clone-leaked classes. Cloud ran it on the on-disk c4_findings parquet (Code4rena + Sherlock, 2021-22).

## Cloud delivered (on branch)
`ENRICH_audit_findings_manifest.jsonl` — 291 findings: **AccessControl 64 Sherlock(clone-free) + 108
Code4rena(overlap); Reentrancy 47 Sherlock + 72 Code4rena.** Metadata only (title/severity/status/
repo/url + snippet abstract-hash; no source). Each has `code_repo_guess` to materialize.

## Honest limit
On-disk parquet is **2021-22 and small → 111 clone-free, below 245/class.** Not enough alone.
The VOLUME is the **live 2024-26 stream**, which is NOT on disk and needs local scraping:
- **Solodit** (no bulk API → use the `BowTiedSwan/solodit-api-skill` MCP, filter platform≠Code4rena,
  class=AccessControl/Reentrancy, 2024-26) → same manifest schema.
- **Sherlock** `sherlock-protocol/sherlock-reports` 2024-26 judging repos (clone, parse findings).
- **CodeHawks** contests 2024-26.

## Materialize (local)
For each finding: clone `code_repo_guess` (code-423n4/<slug> or sherlock-audit/<slug>) **at the
audited commit**, extract the flagged contract (from the finding's lines-of-code ref), map CL10 on
source, dedup vs train (Code4rena rows = overlap-risk, check hard; Sherlock ~clone-free), adjudicate
→ GOLD-AUDIT, human-review a sample for cert gold.

## Expectation
On-disk 111 clone-free + live 2024-26 Solodit/Sherlock pull is the path to lift AC + Reentrancy
toward 245. AC is the better bet (abundant in modern audits + the AC miner 1,850). Report per-class
clone-free counts after materialize+dedup.
