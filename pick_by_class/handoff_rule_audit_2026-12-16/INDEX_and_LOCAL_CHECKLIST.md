# Handoff index — rule-static audit + comparator fix + v8 holdout prereg (2026-12-16)
Repo mismatch: prepared in Vuln-solidity (cloud), destination solidity-vuln-pipeline. Nothing edited/committed/pushed. No train, no 98% claim.

Files:
- RULE_AUDIT_REPORT.md            — root cause (plumbing), evidence, impact.
- build_kit_v7_comparator_fix.diff — DRAFT one-line fix (RULES_V11=1 in the pid-cache flags).
- PREREG_modern_holdout_v8_DRAFT.md — prereg for an independent modern holdout (precision>=98% operating point, coverage/recall/abstention, 2 independent label sources, >=149 family-independent 0-FP, UNSURE worst-case).

## Local scoring checklist (Codex / local agent) — needs local KEY/labels/feature cache
1. Re-cache v7 item pids with production flags: RULES_V10=1 AND RULES_V11=1 (apply build_kit_v7_comparator_fix.diff), rerun the
   pid-cache step only. (Optional: RULES_ACC_INTERPROC=1 via Project file_anchors for AccessControl; not needed for TOD/UR.)
2. Confirm TOD_V14_APPROVE_RACE, TOD_V15_SPOT_BOUND/TOD_DEFI_* and RET_V12_NAMED now appear in the cached pids of the relevant
   v7 items (grep the KEY).
3. Rerun score_v7 RULE block only: RULE-ANY=any(pid); RULE-BEST=max wAP over the v11 pid union; keep ARM_S+D scores unchanged.
4. Report, per class (UR, TOD): old vs new rule_best, new diff = wAP(S+D) - max(rule) with family-cluster bootstrap lb95.
5. Decision: if TOD lb95 <= 0 after the fix, withdraw the TOD POSITIVE (plumbing-corrected); same test for UR.
6. Do NOT change the production gate, do NOT train, do NOT claim 98% — the v8 independent holdout (prereg) is the precision test.

- TOD_010_FINDINGS.md — TOD_010 (SWC-114) is disabled by default (V4_TOD010=0), absent from the v7 comparator flags; reason indep CGT P 0.957->0.756. Do not relabel the DoS rule; tighten+adjudicate before enabling. (snapshot @ c9a214c)
