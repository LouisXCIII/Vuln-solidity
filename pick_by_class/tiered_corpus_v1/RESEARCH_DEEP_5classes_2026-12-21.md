# Deep research: the 5 problem classes — why, the real lever, feasibility

The big finding: the gold-manufacturing technique that worked for **DoSGas (Gas Gauge runtime
witnesses, 1→331)** generalizes. For every weak class, the credible path to certifiable gold is a
**witness** (SMT proof / runtime PoC / on-chain exploitation), not more scraping. Witnessed labels
are non-LLM gold by construction — exactly what the 98% claim needs. Per class below.

## Reentrancy — 257 (tight) → can be made SOLID
Well-resourced; easy to firm up past 263 (even K=10).
- **ScBench** (arXiv 2603.00890): pulls verified source + runtime bytecode, reviews on-chain tx
  history for **actual exploitation** — **185 reentrancy (95 vuln / 90 safe), runtime/on-chain
  confirmed** = gold-by-witness.
- **Reentrancy Scenarios Dataset** (arXiv 2603.26497): 143 manually-verified MWEs + **432 real
  contracts** relabeled/consolidated from prior sets.
- **SmartPoC** (arXiv 2511.12993): generates PoC exploits, runtime-validates — 236 confirmed bugs
  of 545 findings (multi-class, incl. reentrancy).
- **SCRUBD** (arXiv 2412.09935): real + synthetic, crowdsource + manual; flags the mislabeled
  older Turn-The-Rudder set.
- **Lever:** fetch ScBench-reentrancy (95 on-chain) + Reentrancy-Scenarios (432) → dedup vs our
  257 + SmartBugs/holdout → comfortably ≥263. **Verdict: upgrade tight → solid.**

## IntegerOU — ~89 exploitable (+485 CVE-rule) → SMT witness is the clean lever
- Caveat that explains the ~12% exploitability: **Solidity ≥0.8 has built-in overflow checks** →
  overflow is only exploitable in **pre-0.8 or `unchecked{}`** code. So exploitable-IntegerOU is a
  pre-0.8 phenomenon; most "overflow" flags on modern code are dead.
- **SmarTest** (USENIX'21, prl.korea.ac.kr): 443 contracts with **CVE-reported arithmetic** vulns
  + symbolic transaction-sequence enumeration (overlaps our CVE set).
- **VeriSmart** (S&P'20): arithmetic verifier — can emit an **overflow witness** (a reachable
  input making the overflow affect value) = **SMT-confirmed gold**, the IntegerOU analogue of Gas
  Gauge's runtime witness.
- **Lever:** run VeriSmart/SmarTest over our 480 CVE-rule + 741 CGT IntegerOU (pre-0.8 subset) →
  keep only SMT-witnessed overflows → exploitable-gold. This both **confirms exploitability** and
  **manufactures gold** past 245. **Verdict: reachable with an SMT pass (moderate effort).**

## CallToUnknown — ~1,450 real (val=0) → exploit-PoC + fragile dedup
- **No public SWC-112-labeled dataset exists** (search confirms the scarcity we measured).
- **Zhang et al. ICSE'25**: 2,031,422 Ethereum proxies — but proxies are mostly **safe forwarding**;
  only the unguarded-arbitrary-delegatecall subset is CTU (needles in a haystack).
- **"Dark Side of Upgrades"** (arXiv 2508.02145): 83,085 upgraded contracts / 20,902 upgrade chains.
- **HF `3it/bitaudit_verification_dataset`**: proxy contracts tagged "dangerous delegatecall"
  (SWC mapping unconfirmed).
- **Lever:** the real gold is **DeFiHackLabs exploit PoCs** (Foundry, runtime-confirmed) + our
  ~1,450 real after cross-chain clone-dedup + human review. Proxy mega-datasets are mostly noise.
  **Verdict: can reach ~245 only if clone-dedup is kind AND human review holds**; fragile — keep
  the abstain fallback.

## AccessControl — ~107 (FORGE dead 0.03) → ASE benchmark + PoC, borderline
- **ASE 2025 "Have We Solved Access Control…"** (researchr LiuWSWL25): **180 real AC vulns**
  manually curated from CVE + DeFiHackLabs + Code4rena. Tools get 3–8% recall, LLMs 53–75% →
  intrinsically hard, but 180 is **clean**.
- **HF `almanax/w3sa-solidity-access-control`**: 18 High-sev AC (Code4rena), gated (contact).
- **TRACE** (arXiv 2510.19254) on DAppSCAN; **CKG-LLM** reused 1,844 FORGE-AC (weak).
- **Lever:** fetch ASE 180 + HF 18, dedup vs our DeFiHackLabs/Code4rena + the 54 mined-adjudicated
  + 107 → net could approach **~200–237** (tight). AC positives are exploit/PoC-confirmable
  (unprotected privileged op → PoC that calls it). **Verdict: abstain → possibly certifiable with
  the ASE set + PoC pass; still the riskiest of the "fixable" four.**

## Timestamp — ~6 exploitable → hardest; SEU manual set is the fallback
- **Southeast University benchmark (Zenodo 7606610, restricted/available-after-request)**: 4,364
  contracts, 10 types incl. **TD manually labeled as "timestamp decides a critical action like
  sending ether"** = exactly exploitable-TD. **Cloud can't reach Zenodo; local must request.**
- **Liu et al. "Resource 3"** (GitHub, public): 2,953 contracts, pattern + manual; a 2,242 TD subset.
- **SWC-120 2026 paper**: argues most TD labels are unreliable — count vulnerable **only if the
  timestamp actually affects the outcome** (= our exploitability filter, independent confirmation).
- **Lever:** SEU-TD (manual, request) + Liu manual-TD, keep only value-gating timestamp → gold.
  But exploitable-TD is **intrinsically rare** (miner-manipulable timestamp affecting value), and
  there is no clean runtime witness (timestamp-manipulation PoC is subtle). **Verdict: improvable
  from ~6 to dozens, but likely stays precision-coverage.** The honest one to keep in abstain.

## Cross-cutting strategy (the real takeaway)
Stop treating labels as something to eyeball; **witness them**:
- DoSGas → fuzzer out-of-gas (done, 331).
- Reentrancy / CTU / AccessControl → **Foundry PoC + on-chain tx replay** (ScBench, SmartPoC,
  DeFiHackLabs) — exploit-confirmed gold.
- IntegerOU → **SMT overflow witness** (VeriSmart/SmarTest) on the pre-0.8 subset.
- Timestamp → no clean witness → manual (SEU) + value-gating filter; keep abstain.
This is the method that makes a 98% claim defensible (gold = proof, not vote) and is how the weak
classes move from "support numbers" to "certifiable." Feasibility order to attempt:
**Reentrancy (easy) → IntegerOU (SMT) → AccessControl (ASE+PoC) → CTU (dedup+PoC) → Timestamp (hard).**

### Access / overlap notes
Zenodo (7606610 + Smart-LLaMA) is cloud-IP-throttled → **local fetches**. Most sets derive from
Code4rena / DeFiHackLabs / SmartBugs — **dedup vs what we hold + vs holdout/protected before
counting** (recurring leakage risk). HF gated sets need the account's accept-terms click.
