# Campaign plan: fresh clone-free gold for the 5 clone-leaked classes (2026-12-22)

Target the 5 classes stuck on clone-leakage (not world-scarcity): **DoS, TOD, UncheckedCall,
Reentrancy, AccessControl** — each needs ~245 clone-free holdout families.

## Hard math first (honest)
**On-chain EXPLOIT victims alone CANNOT reach 245/class.** Measured yield: ~14 CL10 per year of
incidents (7 Reen, 5 AC, 2 CTU from 57 2024 victims). Over 2024–26 that is **~15/class total** —
two orders of magnitude short of 245. Exploit victims are **runtime-gold anchors**, not volume.

## The real fresh-clone-free VOLUME lever: 2024–26 AUDIT findings
Recent audit contests audit **post-2023 protocol code** → disjoint from the pre-2023 train →
clone-free, and findings are **expert-verified**. This is where 245/class can come from:
- **Sherlock** (`sherlock-protocol/sherlock-reports`, public): 313 report PDFs of 2024–26 audits.
- **CodeHawks / Cantina** (via **Solodit** non-Code4rena filter): hundreds of 2024–26 contests,
  thousands of findings, filterable by class.
- These are **NOT** in our Code4rena-derived train (different contests/years) → clone-free.
Cost: extraction (PDF/Solodit → finding → audited-repo source on GitHub → map CL10). Medium-high,
but it is the only source with the VOLUME for 5 classes.

## Per-class realistic outlook (fresh clone-free)
| class | on-chain exploits | 2024-26 audit findings | miner | realistic to 245? |
|---|---|---|---|---|
| **AccessControl** | ~5/yr (top-2025 class) | abundant (AC is a top audit finding) | AC miner ~1,850 | **best shot** |
| **Reentrancy** | ~7/yr | common in audits | miner weak (0.125) | **good via audits** |
| **DoS** | few | moderate (griefing/gas) | — + eTainter 28 | moderate |
| **UncheckedCall** | few | moderate | — | moderate |
| **TOD** | rare on-chain | rarer in modern audits (MEV ≠ TOD) | — | **hardest of the 5** |

## Pipeline (cloud delivers tools; local runs with key + Solodit)
1. **On-chain exploit victims** (anchors): `fetch_etherscan_victims.py` (ready) +
   `SAMPLE_victims_dfhl_2024_26.jsonl` + new tracker lists → GOLD-ONCHAIN. Thin but strongest tier.
2. **Audit-finding harvest** (volume): Solodit non-Code4rena pull (Sherlock/CodeHawks) by class →
   finding → clone the audited GitHub repo at the audited commit → extract the flagged contract →
   map CL10 → adjudicate → GOLD-AUDIT. This is the main 5-class lever; build the harvester next.
3. **AC miner** (running, ~1,850) + **Sainas-323** (gold-by-proof anchors).
All: dedup vs train+protected+holdout (should be ~0 for 2024+); tier on-chain/proof > audit-manual
> agent-gold; human-review a sample to promote to cert gold.

## Honest timeline + expectation
Weeks, not days. Realistic landing: **AccessControl and Reentrancy are the two most likely to reach
245** (abundant in 2024-26 audits + AC miner); DoS/UncheckedCall moderate; **TOD is the hardest of
the five** (rare in modern audits — MEV front-running is not classic SWC-114 TOD). So this campaign
likely converts **2–4 of the 5**, not all 5 — plus the on-chain anchors raise every class's tier.

## Next concrete step
Cloud: build the **audit-finding harvester** (Solodit/Sherlock → repo-at-commit → flagged contract
→ CL10) — the volume lever. Local: run on-chain fetch (key) + the harvester (Solodit) +
clone-check. Report per-class fresh clone-free counts → cloud updates eligibility + K.
