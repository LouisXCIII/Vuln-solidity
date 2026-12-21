# Handoff → local agent: run the IntegerOU SMT-witness pipeline (higher timeout)

Goal: turn the 480 SILVER-CVE-rule IntegerOU positives into **SMT-witnessed GOLD** — keep only
contracts where Mythril proves a **reachable SWC-101 overflow with a discovery tx sequence**
(a concrete witness = non-LLM gold, the IntegerOU analogue of Gas Gauge's runtime witness). This
lifts IntegerOU gold from ~89 toward the 245 threshold.

## Cloud pilot finding (why you run it, not cloud)
- Mythril v0.24.8 works and the pipeline is validated, but it is **~2–3 min/contract** and at
  **`--execution-timeout 60` the witness rate was 0/2 — both TIMED OUT before reaching the
  overflow** (CVE-2018-10299, CVE-2018-10376, real overflow CVEs). 60s is too short; cloud is both
  slow and under-timed. **Run locally with a much higher timeout and more compute.**
- Timeout ≠ SAFE: non-witnessed contracts stay SILVER-CVE-rule, never downgraded.

## Pipeline (on the branch)
`pick_by_class/tiered_corpus_v1/smt_witness_integerou.py` — resumable, per-contract hard timeout,
metadata-only output (`ENRICH_integerou_smt_witnessed.jsonl`: uid, cve_id, solc, status,
smt_witness, tier GOLD-SMT if witnessed).

## Environment setup (reproduce locally)
1. `python3 -m venv venv && . venv/bin/activate && pip install 'setuptools<69' wheel && pip install mythril`
   (the `setuptools<69` pin avoids the pyethash `install_layout` build failure).
2. Wire local solc so Mythril does not download (solc-bin host is often blocked):
   symlink your solc 0.4.x/0.5.x binaries into `~/.solcx/solc-v<X.Y.Z>` (the pipeline picks the
   pragma's version, else the highest installed patch of that minor).
3. Point `MYTH` in the script at your venv's `myth` binary.

## Run
- Recommended: **`--exec-timeout 300`** (try 600 on timeouts), process the full CVE-IntegerOU set
  (485 contracts; cloud materialized them to `data/contract_sources/<CVE>.sol` from the
  CVE-Smart-Contracts zip). Parallelise across cores (the script is per-contract; shard the file
  list and merge the `ENRICH_integerou_smt_witnessed.jsonl` outputs).
- Also worth trying on the **741 CGT IntegerOU** (pre-0.8 subset) for more witnesses.

## Faster / more precise alternative (optional)
Mythril is a general engine. For arithmetic specifically, **VeriSmart (S&P'20)** and **SmarTest
(USENIX'21)** are purpose-built overflow provers — faster and more precise if you can build them.
Either way, keep only **witnessed** contracts as GOLD-SMT.

## After the run — report to cloud
- `#GOLD-SMT witnessed` per source (CVE / CGT) and the per-contract median time at your timeout.
- Then IntegerOU gold = ~89 CGT-exploitable + CVE-manual 5 + **GOLD-SMT witnessed** → check ≥245.
- Dedup the witnessed set vs **CVE-holdout + protected** before counting (mandatory).

## Guardrails
Metadata-only manifests (no third-party source committed; CVE labels CC-BY-4.0, source licenses
vary). Witness = GOLD; timeout/no-witness = stays SILVER-CVE-rule. Never promote on a timeout.
