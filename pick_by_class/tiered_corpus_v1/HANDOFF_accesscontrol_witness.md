# Handoff → local agent: AccessControl gold (the riskiest of the fixable classes)

AC is ~107 gold (FORGE dead at 0.03), target ~237. AC is intrinsically hard (ASE'25 reports tools
get 3–8% recall). Even with everything below, AC may land ~200–237 (borderline) → **keep the
precision-coverage fallback**.

## Cloud already delivered (on the branch)
`ENRICH_cve_accesscontrol_manifest.jsonl` — CVE-Smart-Contracts access-control (SWC-105/106/115/118
+ CWE-284/862/863/285/269), source resolved on cloud: **13 GOLD-CVE (manual_decision) + 17
SILVER-CVE-rule** (metadata only, dedup vs CVE-holdout + protected mandatory). Plus **nssc**
textbook `unprotected_function` + `wrong_constructor_name` (~4, GOLD-didactic, in ext_raw/nssc).

→ AC ≈ 107 + ~13 CVE-gold + ~4 nssc ≈ **~124 clean gold** after dedup — still short of 237.

## Local to fetch + adjudicate (the real lever)
- **ASE 2025 "Have We Solved Access Control…"** (researchr **LiuWSWL25**, Han Liu/Daoyuan Wu/Yuqiang
  Sun/Shuai Wang/Yang Liu; ASE'25 pp.1995–2007): **180 real AC vulns** manually curated from CVE +
  DeFiHackLabs + Code4rena. No GitHub on the abstract — get it from the **paper PDF / authors'
  pages** (tsingpig.github.io hosts the ASE'25 PDF) or email the authors. **Heavy overlap** with
  our CVE/DeFiHackLabs/Code4rena → dedup; net-new maybe ~80–120.
- **HF `almanax/w3sa-solidity-access-control`**: 18 High-sev AC (Code4rena) — **gated** (accept
  terms / contact); local fetches with the account.
- **TRACE** (arXiv 2510.19254): AC on DAppSCAN — a source of repos to mine.
- **Adjudicate the mined pool**: `ENRICH_accesscontrol_pos_candidates.jsonl` (500 @ ~30%) — 54
  already agent-gold-adjudicated; finish the rest + promote via human review / exploit PoC.
- **PoC-confirm**: an unprotected privileged op (selfdestruct/owner-set/mint) → a Foundry PoC that
  calls it from a non-owner = runtime-confirmed GOLD (strongest tier). DeFiHackLabs AC incidents
  are PoC-ready.

## Dedup / tiering
ASE/HF/CVE all derive from CVE/DeFiHackLabs/Code4rena → dedup vs each other + our 107 + protected +
holdout by exact/normalized/abstract-hash/address before counting. GOLD = CVE-manual / ASE-manual /
PoC-confirmed; SILVER = CVE-rule / mined-adjudicated; FORGE-AC stays OUT (0.03).

## After the run — report to cloud
#GOLD AC families after dedup vs 237. If it lands < 237 after the ASE set + PoC pass, AC runs
**precision-coverage with abstention** (don't force it); report coverage honestly.
