# Rare-class (CallToUnknown / DoSGas) — expanded sources (research 2026-12-17)

Correction: earlier "0 samples" was a DASP-mapping artifact. Many samples exist.

## RECOVERED IN-HAND (committed manifests, no new download)
| source | class | count | tier | file |
|---|---|---|---|---|
| CGT by SWC-112 | CallToUnknown | 27 pos / 6 neg | GOLD (verified property) | GOLD via CGT_SWC |
| CGT by SWC-128 | DoSGas | 21 pos / 529 neg | GOLD | CGT_SWC |
| DeFiHackLabs exploit | CallToUnknown | 11 pos | GOLD-EXPLOIT | ENRICH_rareclass_manifest.jsonl |
| Gas Gauge fuzzer out-of-gas | DoSGas | 331 pos | GOLD-RUNTIME | ENRICH_rareclass_manifest.jsonl |
| SmartBugs-Wild raw detectors | CallToUnknown | 2249 (142 delegatecall + 2107 arbitrary-send) | SILVER | SILVER_sbwild_rareclass_manifest.jsonl |
| SmartBugs-Wild smartcheck | DoSGas | 11505 (noisy) | SILVER | SILVER_sbwild_rareclass_manifest.jsonl |
| WEAK mined (VA rules) | CallToUnknown/DoSGas | 1264 / 1300 | WEAK | WEAK_mined_rare_manifest.jsonl |

## EXTERNAL — fetch on LOCAL (cloud blocked: Zenodo 403 datacenter, HF-LFS blocked)
| source | class / labels | scale | label type | license | reach |
|---|---|---|---|---|---|
| **Zenodo 7606610** (benchmark Solidity SCs) | DelegateCall, Reentrancy, Unprotected-Suicide, +7 | **4,364 real, MANUAL** | human → GOLD candidate | check on record | zenodo (local ok; cloud 403) |
| **Smart-LLaMA** (arXiv 2411.06221) | delegatecall subset, **manually annotated** | 379 delegatecall (+1634 call.value) | human → GOLD candidate | per repo | arXiv/repo |
| web3se/smart-contract-intent-vul-dataset (HF) | dangerous-delegatecall | 90k contracts / 48 delegatecall anno | annotation | per card | HF (.sql.gz) |
| mwritescode/slither-audited (HF) | arbitrary-send/delegatecall via Slither | 100k+ | tool (noisy) | per card | HF-LFS (blocked cloud) |
| arXiv 2312.16533 (scanner study) | reentrancy GT 13,773 + 373 hand-labeled 8 types | large | GT + hand | paper | paper/artifact |
| WeiZ-boot/Smartcontract-benchmark (GH) | unsafe delegatecall, tx.origin | 110 cases | curated | per repo | github |
| arXiv 2504.04685 reused set | DelegateCall, Unchecked Call, +8 | 609 vuln / 1117 vulns | mixed | paper | paper |
| DAppSCAN (SWC-112/114) | delegatecall, TOD | — | audit | — | PROTECTED → eval only, NOT train |
| BCCC bccc_full_v2 (IN-HOUSE local) | Class08 = CallToUnknown (SWC-112) | 60,512 files | mixed | — | local; run formal_check dedup |

## Quality caveats (keep discipline)
- SILVER/tool rows (SmartBugs-Wild, slither-audited, smartcheck) = CANDIDATE, low weight; arbitrary-send != delegatecall (review); smartcheck gas-loop very liberal.
- Gas Gauge GPL-3.0 → provenance+hash only; "does not satisfy fuzzer" is NOT verified-safe.
- Manual sets (Zenodo 7606610, Smart-LLaMA) are the GOLD-candidate priority for CallToUnknown — adjudicate + overlap-dedup vs protected (SmartBugs-curated/DAppSCAN) before use.
- Cross-source dedup by address/fp + protected-set family dedup still owed.

## Updated rare-class standing
- DoSGas: ~352 quality pos (CGT 21 + GasGauge 331) + 529 verified neg → WELL COVERED.
- CallToUnknown: 38 verified pos (CGT 27 + DHL 11) + 2249 SILVER in-hand; BIG upside pending LOCAL fetch of Zenodo-7606610 (4364 manual) + Smart-LLaMA (379) + BCCC Class08. Negatives thin (6) — needs sourcing.

## CallToUnknown — expanded (2026-12-17 round 2)
In-hand mined delegatecall (SILVER_delegatecall_mined_manifest.jsonl, 388): 52 strong-unguarded
(best SWC-112 candidates), 245 strong-guarded (delegatecall-proxy -> adjudicate as NEGATIVE
candidates, helps thin neg=6), 91 delegatecall-present. Mechanism-confirmed; needs guard
adjudication (upgradeable-proxy = SAFE). cgt/actool redistributable; dfhl/fiesta label+hash only.

External delegatecall-labelled (fetch on LOCAL):
- Liu et al. (arXiv 2501.02229) — "Dangerous Delegate Call" 97 samples, real Etherscan, github resource.
- LLM-SmartAudit (arXiv 2410.09381) — 110 cases incl unsafe delegatecall (Code4rena-derived).
- FORGE (arXiv 2506.18795) — LLM-driven large-scale SC vuln dataset (SILVER, LLM-labels).
- GiAnt corpus (arXiv 2606.07363) — 7711 findings/388 contests incl delegatecall (SILVER, LLM-judge).
- SARMF-Bench (Mendeley kd3vcpnn9v); 3it/bitaudit_verification_dataset (HF).
- WeiZ-boot/Smartcontract-benchmark (110 cases, unsafe_delegatecall).

NOTE: Zenodo 7606610 is "available after request" (RESTRICTED) -> 403 even on normal IPs
unless access is granted; request access or use the above instead.
