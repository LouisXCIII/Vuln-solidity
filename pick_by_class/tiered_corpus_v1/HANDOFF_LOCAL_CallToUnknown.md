# HANDOFF → LOCAL (Codex): CallToUnknown enrichment (adjudicate + fetch)

Branch claude/confident-mendel-pqksv9. Goal: firm up CallToUnknown (SWC-112) positives AND
negatives — the thinnest class (was 27 pos / 6 neg).

## On the branch now (provenance+hash; materialize source locally)
- SILVER_delegatecall_mined_manifest.jsonl — 388 mechanism-confirmed delegatecall contracts:
  * 52 strong-unguarded  -> POSITIVE candidates (delegatecall on user/param target, NO guard)
  * 245 strong-guarded   -> NEGATIVE candidates (onlyOwner/initializer -> upgradeable-proxy = SAFE)
  * 91 delegatecall-present -> weak
  (cgt/actool redistributable; dfhl/fiesta = label+hash only, source already local)
- GOLD (verified, 23): DeFiHackLabs exploit (11) + bit-benchmark (12) — 100% mechanism-verified.
  NOTE: CGT has 0 gold SWC-112 (the earlier "CGT 27" was tool-fired, not CGT ground-truth; dropped).
  See CTU_EXPANSION_2026-12-17.md and ADJUDICATE_ctu_worklist.jsonl (654 families: 76 POS, 375 NEG, 180 weak).
- SILVER_sbwild_rareclass_manifest.jsonl — 2249 (142 delegatecall-specific + 2107 arbitrary-send=review).

## 1. Adjudicate (turns candidates -> GOLD pos/neg; cheapest, no fetch)
- 52 strong-unguarded: confirm the delegatecall TARGET is attacker/param-controllable and reaches
  a privileged effect with NO guard -> label VULN (CallToUnknown GOLD). PoC/manual.
- 245 strong-guarded: confirm it is an upgradeable-proxy / guarded delegatecall (owner/initializer)
  -> label SAFE (CallToUnknown verified NEGATIVE) — this fixes the neg=6 scarcity.
- Use independent/manual review (non-LLM for GOLD); record evidence.

## 2. Fetch external delegatecall-labelled (local; SKIP Zenodo 7606610 = restricted/available-after-request)
- Liu et al. (arXiv 2501.02229) — 97 "Dangerous Delegate Call", real Etherscan, github resource.
- LLM-SmartAudit (arXiv 2410.09381) — 110 cases incl unsafe delegatecall (Code4rena).
- Smart-LLaMA (arXiv 2411.06221) — 379 delegatecall manually annotated.
- BCCC bccc_full_v2 (IN-HOUSE local, 60,512) — Class08=CallToUnknown; run formal_check_bccc_v2 to dedup vs protected.
Each: license + sha256 + disk + leakage-check (vs holdout/protected) before use; internal-only if no license.

## 3. Merge
- Tier: GOLD-exploit(DHL) > GOLD-verified(CGT/adjudicated) > GOLD-curated(bit) > SILVER(mined/raw) > WEAK.
- arbitrary-send (2107) != delegatecall -> review before trusting as CallToUnknown.
- Dedup exact/normalized/address/abstract-hash across all sources + vs protected + release_v2.
- Negatives for PPV: only verified (CGT property_holds=f + adjudicated guarded-proxy); tool-silence != SAFE.

## Target
CallToUnknown ~50 GOLD + 52 adjudicated-pos + Liu/SmartAudit/BCCC -> aim hundreds of clean GOLD;
negatives 6 -> + 245 adjudicated guarded -> enough to estimate FP. Still may fall short of 299
independent for 99% cert -> report coverage honestly, pursue at moderate coverage with abstention.
