# RULE_TP_MATRIX (template — fill on local against GOLD per class)

A rule/detector match is a CANDIDATE, not a TP. Fill exact counts measured on the GOLD
split (CGT verified + exploit/human), per source and per compiler era. Scanner labels are
NOT gold; SAFE only when the property is verified or a fix is confirmed — tool silence is
UNLABELED, never a negative.

Columns (one row per detector × class × source × era):
| detector | rule_id | class(CL10) | source | era(solc) | TP | FP | FN | unanalyzable | precision | recall | evidence_note |
|---|---|---|---|---|---|---|---|---|---|---|---|

TP counts a firing ONLY when the per-class proof in TIERS.md "Rule discipline" holds
(reachable sink + guard/callback/boundary + impact), verified by PoC/fork/SMT/fuzz or an
independently-verified audit. Otherwise the firing is FP (contradicted by GOLD) or
unanalyzable (no source / closed-source / compile fail). FN = GOLD positive the detector
missed. Report precision–coverage with one-sided Clopper–Pearson lower bounds, not raw
scanner accuracy. Validate at least: suicidal, arbitrary-send, reentrancy-eth,
unchecked-lowlevel (Slither), plus the project's REEN_*/ACC_*/CTU_*/TOD_* rules.
