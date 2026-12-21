# Deep research v2: clone-proof fresh gold for the collapsed classes (2026-12-21)

Phase 1 proved the binding constraint is **blind-holdout-eligible gold** (zero train clone), and
most of our gold is cloned into the 740k weak train. The fix is NOT more scraping of
SmartBugs/CGT/Code4rena derivatives (they clone into train) — it is **fresh sources that post-date
the train corpora and are witnessed on-chain/by PoC**. Those are clone-free by construction AND
carry the strongest label tier.

## The strategic lever: post-2023 on-chain exploits
Our train corpora (SmartBugs, CGT, ScrawlD, FORGE-from-Code4rena) are overwhelmingly **pre-2023**.
Real exploits from **2024–2026** therefore have **no clone in train**, and their victim contracts
are **on-chain-confirmed** (the exploit happened) = GOLD-ONCHAIN, the strongest tier. 2025 trackers
report **access-control flaws persist as a top exploit class** — exactly the class that collapsed
to 21. So recent exploit trackers are the single best clone-free lever, especially for AC / CTU /
Reentrancy.

### Fetch (local; needs Etherscan API + root-cause labels)
- **DefiLlama hacks API** — structured hacks DB (date, amount, chain; some root-cause).
- **De.fi "Rekt Reports"** — per-incident category incl **"Access Control"** (monthly 2025).
- **Immunefi loss dataset / scoreboard** — root-cause classes over 6 years.
- **Chainsec DeFi-hacks timeline**, **Halborn "Top 100 DeFi Hacks"** — victim + date + amount.
- **DeFiHackLabs 2024–2026** — already partly local (248 indexed); pull the newer entries.
Recipe: victim address + root-cause → fetch verified source from Etherscan → map root-cause→CL10 →
GOLD-ONCHAIN. Dedup vs train (should be ~0 overlap, being post-2023) + protected/holdout.

## PoC-witnessed datasets (runtime GOLD, mostly fresh)
- **Proof-of-Patch (ASSERT-KTH, arXiv 2511.02780) — CLOUD HAS IT**, extracted:
  `ENRICH_proofofpatch_manifest.jsonl` = **16 CL10 PoC-witnessed** (Reentrancy 6, AccessControl 5,
  DoS 3, UncheckedCall 2), Code4rena 2022–2025, each with a Foundry fix-test. **Caveat: Code4rena-
  derived → may overlap FORGE/train; dedup first.** No LICENSE → provenance+hash + materialize from
  the repos. Small but PoC-tier.
- **Web3-AEG / "Prompt to Pwn" (arXiv 2508.01371)**: first curated public dataset of real-world PoC
  exploits, disclosed contracts 2021–2025, verifiable source + Foundry PoC. Multi-class → map CL10.
- **PoCo (arXiv 2511.02780)** / **EvoPoC (2605.02868)** / **Neuroforger (2605.31389, "certified
  violation witnesses via LLMs")** — 2025–26 PoC/witness generators; use their released corpora.
- **SmartPoC (2511.12993)** — 236 runtime-confirmed of 545 findings.

## Per-class, clone-proof plan
- **AccessControl (21 → ?)**: biggest win — 2024-25 AC exploits are abundant (trackers) + Proof-of-
  Patch 5 + ASE-180 + Web3-AEG. On-chain victims are clone-free. Realistic path to ≥149 (pointwise).
- **Reentrancy (27 → ?)**: ScBench 95 (already delivered, clone-check it) + Proof-of-Patch 6 +
  Web3-AEG + trackers. Should clear pointwise, maybe family-wise.
- **DoS/DoSGas (140 / 9)**: Gas Gauge 331 (clone-check — it is the pre-merge-artifact fix) +
  **eTainter** 28 hand-annotated gas-DoS + Proof-of-Patch 3 + trackers' DoS-griefing incidents.
- **CTU (16)**: proxy/delegatecall 2024-25 exploits (Parity-class) from trackers + local 1,696;
  no public set, so on-chain + local is all there is.
- **IntegerOU (296)**: already clears; the SMT-witness run + CVE confirm it. Fix (b) removes 0.8+
  false positives — count only pre-0.8/unchecked.
- **Timestamp (16)**: still hardest — SEU/Liu manual + value-gating; trackers rarely log TD as a
  root cause. Keep precision-coverage.

## Why this beats the clone-leakage wall
Pre-2023 academic corpora are saturated into train, so their gold is clone-burned. **Post-2023
on-chain exploits are disjoint from train and self-witnessing.** This is the clean way to
manufacture holdout-eligible gold for AC/Reentrancy/DoS/CTU without touching train. Priority:
**AccessControl and Reentrancy first** (most 2024-25 on-chain victims, clearest witness).

## Handoff
Cloud delivered `ENRICH_proofofpatch_manifest.jsonl` (16 PoC-witnessed, dedup Code4rena). The rest
(trackers → Etherscan source, Web3-AEG/PoCo repos, eTainter) are local fetches (Etherscan API +
GitHub). Tier on-chain/PoC = GOLD; dedup vs train + protected + holdout before counting; report the
post-fetch holdout-eligible table.
