# Handoff → local agent: Reentrancy witness gold (cloud delivered part of it)

Reentrancy was 257 gold (tight at K=10=263). The lever is ingesting **verified** reentrancy sets
and tiering by verification method. Unlike IntegerOU, this is light (fetch + dedup), no heavy run.

## Cloud already delivered (on the branch)
`ENRICH_reentrancy_scbench_manifest.jsonl` — **ScBench** (653-contract analyzer study, MIT, already
in `ext_raw/scbench`; its `label` column is human/on-chain-verified): **95 VULN (GOLD-ONCHAIN) +
90 verified SAFE**. Only ~10 addresses overlap our CGT reentrancy → **~85–95 net-new positives +
~85 verified negatives**. Pipeline: `ingest_reentrancy_witness.py --scbench` (metadata only).

→ Reentrancy ≈ **257 + ~90 ≈ 345** after dedup — clears 263 (K=10) and 245 (K=7). **Tight → solid.**
(Still gate: dedup these 185 vs our existing 257 by `abstract_sha256` + vs protected/holdout.)

## Local to fetch + ingest with the same pipeline (`--srcdir <dir> --labels <csv>`)
Tier by verification method: on-chain-replay/runtime = GOLD; manual = GOLD-manual; relabel = SILVER;
drop synthetic.
- **Reentrancy Scenarios Dataset + Aggregated Benchmark** (arXiv 2603.26497, "Reentrancy Detection
  in the Age of LLMs"): RSD **143 manual MWEs** + **432 real relabeled** contracts. No GitHub/HF on
  the abstract page; the paper says "included in supplementary material" → try the **arXiv TeX
  source tarball** `https://arxiv.org/src/2603.26497` (ancillary data is often bundled there), else
  contact authors. RSD = GOLD-manual; Aggregated 432 = SILVER-relabel (re-verify before GOLD).
- **SCRUBD** (arXiv 2412.09935): real + synthetic reentrancy + unhandled-exceptions. Use the
  **real** subset only (drop synthetic); it flags the older **Turn-the-Rudder** (2303.13770) as
  mislabeled — do not trust TtR labels.
- **SmartPoC** (arXiv 2511.12993) / **Web3-AEG** (2508.01371): Foundry-PoC runtime witnesses — the
  strongest tier (GOLD-RUNTIME) if you can run the PoCs; small counts but gold.
- **ReSect** (Zenodo 19208343): reentrancy transaction analysis — Zenodo is cloud-throttled, local
  fetch.

## Dedup / tiering rules
Dedup every source vs our 257 + ScBench 185 + **protected + holdout** by exact / normalized /
abstract-hash / address before counting. Keep negatives only if verified (ScBench SAFE 90 qualify;
tool-silence does not). Synthetic never to gold/holdout.

## After the run — report to cloud
#GOLD reentrancy families after dedup (target ≥263 for K=10 headroom; ≥245 for K=7). With ScBench
alone Reentrancy already clears; the extra sets add margin + more verified negatives.
