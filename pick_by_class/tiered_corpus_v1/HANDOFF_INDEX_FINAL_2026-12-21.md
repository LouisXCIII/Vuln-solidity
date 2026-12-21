# FINAL handoff index → local agent — 2026-12-21

Single entry point for everything cloud produced this cycle, with the local agent's 3 corrections
folded in. Branch `claude/confident-mendel-pqksv9`. All manifests/sheets are provenance+hash or
metadata; third-party source (CGT / GPL Gas Gauge / CVE) is NOT committed — review packets were
delivered out-of-band.

## Local-agent corrections ACCEPTED (override cloud where they conflict)
1. **CTU is NOT 7 families.** Cloud's table used the 18-Dec local result. Current local: **1,696
   CTU VULN functions / 1,332 files (agent-gold)** — upper bound (cross-chain clones not yet
   collapsed). → **CTU moves from "abstain" to certifiable-candidate**: after clone-dedup + a
   human-reviewed sample, hold ~263 real CTU families out of train for the blind holdout.
2. **CGT is already in train** (322 contracts: 929 train lines + 62 val). CGT is the certification
   GOLD source → leaving it in train invalidates the holdout. **Remove all CGT + its near-dups
   from train/val** (negligible loss) to reserve CGT for certification. ENDORSED.
3. **Holdout must be built through the SAME corpus pipeline** (sol→AST→slice), not via enrich,
   or the model is scored on construction not real bugs (pilot: 98.1% edge-slice by corpus
   formula). ENDORSED.
Plus: local has 862 Gas Gauge sources → it dedups the 331 DoSGas vs protected itself.

## Revised scope (98% family-wise; thresholds pointwise ≥149, family-wise K=10 ≥263 / K=6 ≥237)
- **Certifiable-track (now up to 7):** DoS 344, TOD ~428, UnusedReturn 311, DoSGas 331 (runtime),
  Reentrancy 257, IntegerOU (after promoting the CVE-rule pool), **+ CTU (new, pending
  clone-dedup + human review to hold ≥263 families)**.
- **Precision-coverage / abstain (2):** AccessControl ~107 (FORGE dead 0.03), Timestamp
  (negatives fixed; exploitable positives ~6).
- All "support" numbers are necessary conditions; real cert = one blind-holdout pass at 0 FP.

## Artifacts on the branch (what to consume)
Worklists + runbooks: `ADJUDICATE_ctu_worklist.jsonl` (609) · `ADJUDICATE_dosgas_worklist.jsonl`
(936) · `ADJUDICATE_allclass_worklist.jsonl` (24 control rows) · `ADJUDICATE_ctu_runbook.md` ·
`ADJUDICATE_dosgas_runbook.md`.
Candidate manifests (provenance+hash): `ENRICH_ctu_delegatecall_v2_manifest.jsonl` (243) ·
`ENRICH_accesscontrol_pos_candidates.jsonl` (500, ~30%) · `ENRICH_timestamp_neg_candidates.jsonl`
(1192, ~97% per local) · `ENRICH_cve_integerou_manifest.jsonl` (485: 5 GOLD-manual + 480
SILVER-CVE-rule, MANDATORY dedup vs CVE-holdout).
Human-review verdict sheets (blank, metadata only): `REVIEW_PACKET_ctu_cgt_swc112.verdicts.jsonl`
(27) · `REVIEW_PACKET_dosgas_cgt_swc128.verdicts.jsonl` (15) ·
`REVIEW_PACKET_dosgas_gasgauge_runtime.verdicts.jsonl` (331). Source packets delivered out-of-band.
Tools: `build_review_packet.py` (--decisions / --cgt-swc / --gasgauge) · `mine_delegatecall_v2.py`
· `mine_ac_timestamp_v1.py`.
Docs: `FINAL_SUPPORT_AND_SCOPE_2026-12-21.md` · `TIERING_allclass.md` ·
`RARECLASS_ADJUDICATED_SUPPORT_2026-12-18.md` · `CTU_EXPANSION_2026-12-17.md` ·
`MINE_AC_TS_candidates_2026-12-17.md`.

## Agreed pipeline plan (local executes)
Build top-up train AND certification holdout together via the corpus formula. **Holdout = CGT +
Gas Gauge + ~20% of the real (human-reviewed) CTU families**, family-separated from train
(clone-closed). Remove CGT+near-dups from train/val first. Dedup every gold source vs
protected + holdout + CVE-holdout before counting. Then the single blind-holdout pass at 0 FP.

## Answers to the local agent's 4 questions (cloud recommendation)
1. **Push the response letter to the cloud branch?** Yes — push `MAILBOX_to_cloud_*` so the
   corrections are on-record on `confident-mendel-pqksv9`; it is a doc, low-risk. (Cloud could not
   see it: local pushes have not been reaching `louisxciii/vuln-solidity`; if gh auth still fails,
   attach it as before.)
2. **Remove 322 CGT from train/val?** Yes — required. CGT is the certification gold; keeping it in
   train is train/holdout leakage. Loss is negligible. Do it before the rebuild.
3. **Human review (27 CTU + 331 Gas Gauge, verdicts blank).** Only human review promotes
   agent-gold → gold. Prioritise: a 25-row sample per sheet to establish precision, plus the full
   27 CTU-vs-AC (small). CVE-IntegerOU 480-rule pool needs the same spot-check to lift IntegerOU
   over threshold.
4. **release_v2 + 6h rebuild.** Recommend **RETIRE release_v2** (keep as T4-AGENT reference, never
   gold, excluded from holdout) rather than drop — preserves history. Run the ~6h rebuild once CGT
   is pulled from train and the holdout corpus is specified.

## Honest bottom line (unchanged)
99% across all 10 classes is not supported by public data. With these corrections the realistic
claim is **98% (family-wise) on ~7 classes** (the 6 + CTU, if CTU clone-dedup + review hold ≥263
families), precision-coverage on AccessControl + Timestamp. The verdict is the one blind-holdout
pass; this index only makes every class ready for it.
