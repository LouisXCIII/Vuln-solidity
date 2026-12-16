# DRAFT PREREG — modern independent holdout for UnusedReturn & TOD (precision >= 98% operating point)
# Target repo/branch: LouisXCIII/solidity-vuln-pipeline, NEW branch from main. NOT pushed by cloud (prepared only).
# Status: DRAFT for the local/formal agent to freeze BEFORE any v8 label is produced. Cloud cannot run it (no torch/GPU/trainset).

## 0. Why (reading of A21/A22, main 9b1252e)
UR and TOD are POSITIVE by wAP vs rules on v7, but (a) wAP != precision; top-20 20/20 does not establish 98%; (b) v7 raters are
r1=r2=Opus 5.5 (AC1 0.978, same-model, not independent); (c) S3 random = 0/60 VULN -> precision at natural prevalence unmeasured;
(d) TOD gain concentrates in token templates (10 non-template VULN after Jaccard>=0.5). This prereg fixes an operating-point
precision test with independent labels, family-independent counting, and abstention.

## 1. Classes & ranker
UnusedReturn and TOD only (A21 priority). Ranker = the v7 S+D model score. Emit a warning ONLY when, in addition to the score
clearing the locked threshold, there is concrete AST/PDG/dataflow or verifier evidence of the subtype (e.g. UR: a low-level
call/transfer whose success/return is assigned-not-checked or dropped on a reachable path; TOD: approve-race allowance overwrite,
or a swap with amountOutMin==0 reachable by an outsider). No evidence in context -> ABSTAIN (counts toward lower coverage, not FP).

## 2. Holdout sampling (independent, by contract/family)
- Source: modern verified contracts NOT in trainset_v1, NOT in any protected/sealed set, NOT in the v7 pool or the D2 reserve
  already viewed (D2 reserve is burned as an independent test). Draw by CONTRACT, split by FAMILY (token 5-gram Jaccard < 0.5 to
  every training item AND to every other holdout item) so near-duplicate token templates cannot inflate N.
- Strata reported separately: (S1) model-top, (S2) rule-hit, (S3) uniform-random — precision at the operating point is reported
  per stratum AND pooled with inverse-probability weights; the headline precision MUST include S3 (natural prevalence).
- Target: >= 149 INDEPENDENT-FAMILY predictions above threshold with 0 false positives for a one-sided 95% lower bound >= 95%
  (Clopper-Pearson). For a one-sided 95% LB >= 98% with 0 FP, ~149 is the count too (0/149 -> LB .980). Count by independent
  family, never by same-template functions.

## 3. Labels: two INDEPENDENT evaluation sources
Confirmation requires agreement of two sources that are NOT the same model family:
  (a) a non-Claude model OR a human reviewer, AND (b) an executable check where feasible (UR: does ignoring the return change a
  reachable outcome; TOD: does the approve-race / min-out==0 path execute against a fork). v7's Opus-only labels do NOT qualify.
UNSURE handling: report both worst-case (UNSURE=VULN and UNSURE=SAFE) and a sensitivity row; a verdict that flips under UNSURE is
reported as underpowered, not POSITIVE.

## 4. Threshold & decision (locked on dev before holdout)
- Choose the operating threshold on a DEV split only (maximise coverage s.t. dev precision >= 0.98). Freeze it here, hash it.
- Report at that threshold on the holdout: precision + one-sided 95% CI, coverage (= fraction of class positives flagged),
  recall, abstention rate, and per-subtype breakdown (A21 subtypes). Do NOT publish 98% unless the holdout one-sided 95% LB >= 0.98
  with independent labels AND S3 included.

## 5. Falsification pre-commit
- TOD: recompute RULE-BEST INCLUDING TOD_V14_APPROVE_RACE (see handoff note); if an active rule matches the template subtype at
  comparable wAP, the model's TOD margin is template recall, and the TOD claim is withdrawn to the non-template residual.
- No new model architecture until this holdout is designed and the falsification check is done.
