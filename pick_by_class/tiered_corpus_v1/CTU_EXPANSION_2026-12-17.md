# CallToUnknown (SWC-112) expansion — 2026-12-17

Branch `claude/confident-mendel-pqksv9`. Goal: squeeze more CLEAN CallToUnknown from
every quality source reachable in cloud, and record — with evidence — where the class
is genuinely exhausted so the train plan stops chasing volume that does not exist.

## What was added this round
`mine_delegatecall_v2.py` → `ENRICH_ctu_delegatecall_v2_manifest.jsonl`
Scanned EVERY non-holdout .sol (2,795 files with a delegatecall/callcode mechanism;
3,505 function hits), incl. yul-assembly `delegatecall(` the first pass missed. Dedup vs
the 388 families already in `SILVER_delegatecall_mined_manifest.jsonl` (abstract-hash).
Crucially the classifier now EXCLUDES standard upgradeable-proxy / diamond / library
forwarding (ERC1967, LibDiamond, `Address.functionDelegateCall`, `*Delegator`,
`_delegate`/`_implementation`) — those are SAFE-by-design, NOT SWC-112.

**243 NEW families** (pools: cgt 51, fiesta 58, dfhl 44, dfhl_sfy 63, scbench 13,
scrawld 10, dfhl_px 4):
- **24 `strong_unguarded`** → CallToUnknown POSITIVE candidates (target is a function
  param / user-controllable storage, no proxy, no guard). Sampled and verified genuine,
  e.g. `proxyCall(address _to, bytes _data){ require(!_to.delegatecall(_data)); }`,
  `forward(bytes _data){ require(callee.delegatecall(_data)); }`.
- **19 `strong_guarded`** → NEGATIVE candidates (onlyOwner/initializer/boardOnly).
- **111 `proxy_forwarding`** → usually-SAFE (standard proxy), negative/exclude.
- **89 `delegatecall_present`** → weak, review.

### CallToUnknown delegatecall pool now (v1 + v2, pre-adjudication)
| bucket | v1 | v2 | total |
|---|---|---|---|
| strong_unguarded (POS cand) | 52 | 24 | **76** |
| strong_guarded (NEG cand)   | 245 | 19 | 264 |
| proxy_forwarding (SAFE)     | — | 111 | 111 |
| weak (review)               | 91 | 89 | 180 |
Plus verified GOLD positives: BitBench **12**, DeFiHackLabs exploit **11** = **23**.

→ **up to 94 positives** before adjudication: 23 GOLD + **71 unguarded cand** (76 minus 5
ACToolBench rows excluded — see below), plus up to **27 CGT swc=112-VULN** if adjudicated CTU
(not AC). Worklist went 654 → **609** rows (−78 protected ACToolBench, +33 CGT-112 reconcile).

**PROTECTED LEAK FIXED:** the v1 delegatecall manifest was mined partly from the ACToolBench
pool, so 78 `mined_delegatecall_actool` rows (5 POS / 58 NEG / 15 weak) had leaked into the
worklist. ACToolBench = sealed_test_v1 (protected) → removed. Post-removal 576 rows
(23/71/317/165) match the local triage exactly.

**CORRECTION (re-corrected after local triage f2ba35f):** my first correction was itself
wrong. The GOLD_cgt_manifest DOES contain **33 rows with `swc=112`** (27 VULN / 6 SAFE) and
**31 with `swc=128`** (15 VULN / 16 SAFE) — I missed them because they are bucketed under
`cl10=AccessControl` (the 112 rows) and `cl10=DoS` (the 128 rows), NOT under OtherLogic where
I looked. So they are **not "tool-fired"** — they are CGT property-labeled rows whose CL10
bucket (AccessControl/DoS) conflicts with the project SWC→CL10 map (112→CTU, 128→DoSGas).
Disposition (agree with local): keep quarantined, resolve on materialized source — a
delegatecall-to-untrusted → CTU, otherwise genuine AccessControl. These 33 are now in the
worklist as `ADJUDICATE_CTU_VS_AC`. CGT SWC-120 (1160, bad-randomness) stays OtherLogic (correct).

## Sources checked and found NEAR-EXHAUSTED for clean CallToUnknown (evidence)
- **CVE-Smart-Contracts (Zenodo, CC-BY-4.0, 568 classified CVEs)**: SWC primary is
  **486/568 SWC-101 (IntegerOU)**; only **1 SWC-112**. This corpus is an IntegerOU
  corpus, not a CallToUnknown source.
- **Code4rena findings (9,449, human-audited, parquet)**: snippets are auditor text
  excerpts — **0** contain a delegatecall, 7 a low-level `.call(`. Mechanism is not in
  the snippet. Usable only as **URLs for local materialize** (40 confirmed callback/call
  findings carry `url`), not drop-in GOLD.
- **not-so-smart-contracts (Trail of Bits)**: ~25 textbook .sol total; delegatecall = 1
  (already counted). Clean but negligible volume.

**Conclusion (empirical):** clean, labelled CallToUnknown barely exists in public data.
568 CVEs → 1; 9,449 C4 findings → ~0 in-snippet. The class is intrinsically scarce.
Strategy for CTU must be precision-coverage (high threshold, low coverage, abstain),
NOT forcing a 5k-sample floor that does not exist outside weak tool-labels.

## The 3 "academic" sets are mostly RE-DERIVATIONS of corpora we already hold
- **Smart-LLaMA (arXiv 2411.06221)** 379 delegatecall = extracted FROM SmartBugs
  (1,634 call.value → 379 delegatecall, **manually annotated**). So ⊆ SmartBugs-wild we
  already have → heavy overlap + **leakage risk vs holdout**; net value = the manual
  annotations. **Code+data: Zenodo record 13860344** ("available to the public").
  *Cloud is IP-throttled by Zenodo (tunnel+TLS OK, GET sent, no response → timeout;
  same as 7606610). Local (residential IP) must fetch.*
- **LLM-SmartAudit (arXiv 2410.09381)** real-world set = **Code4rena 6,454 contracts**
  — same upstream as FORGE (already on branch, label accuracy 3–19%). Not net-new.
- **Liu et al. (arXiv 2501.02229)** 97 "dangerous delegatecall" — Etherscan; still worth
  a local fetch (smaller overlap), adjudicate before use.

## Local to-do (unchanged priority, now with exact pointers)
1. Adjudicate the **76 strong_unguarded** → GOLD pos, and **264 guarded + 111 proxy** →
   verified NEG (fixes neg scarcity for PPV). Independent/manual, non-LLM for gold.
2. Fetch Zenodo **13860344** (Smart-LLaMA) for the 379 manual delegatecall annotations;
   **dedup vs SmartBugs-wild + holdout/protected before trusting** (overlap is expected).
3. Skip restricted Zenodo 7606610. LLM-SmartAudit/FORGE Code4rena already represented.
4. Merge: GOLD-exploit > GOLD-verified(CGT/adjudicated) > GOLD-curated(bit) > SILVER-MECH
   > weak. Dedup exact/normalized/abstract-hash across all + vs protected + release_v2.
