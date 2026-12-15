# Prediction for wave 2 (Reentrancy): written BEFORE any wave-2 item is sampled or rated (cloud session, 2026-12-15)

For the local / formal session that rates wave 2 (PREREG_agent_labels_v1 A9). This file emits no label and changes no rule.
Evidence is in ROOTCAUSE_LEDGER G98.

## Hypothesis
Whether a Reentrancy finding is real is decided by who controls the called contract. When the callee is a constant,
immutable or owner-set address (A9 tag `trusted_callee`), the function is almost never VULN. The forwarding call to
msg.sender or to a parameter followed by a state write (`caller_control_before_update`) carries the class.

## Prediction (on wave-2 Reentrancy labels, agreed plus third rater, QC items excluded)
- P1: the VULN rate of `trusted_callee` items is at most 0.05.
- P2: the VULN rate of `trusted_callee` is lower than that of `caller_control_before_update` (one-sided Fisher exact, p < 0.05).

## Decision, fixed now
- **Confirmed:** P1 and P2 both hold, with at least 30 labelled `trusted_callee` items.
- **Refuted:** the `trusted_callee` VULN rate is 0.15 or more, or its one-sided 95% Clopper–Pearson lower bound is above 0.05.
- **Underpowered:** fewer than 30 labelled `trusted_callee` items. No conclusion either way.
- Anything else: inconclusive. No re-cut of tags or strata after the labels are seen.

## Caveats
- **Partly definitional.** The rater DEF for Reentrancy already says "NOT: calls only to fixed trusted contracts". A low rate
  partly reflects the definition. The informative part is whether raters find exceptions, for example an "owner-set" address
  that a user can in fact control. Read every `trusted_callee` VULN item and record why it is VULN.
- **Regex tag.** The tag is a first-match regex, not the AST classifier of G98. Report how many `trusted_callee` items the
  raters' notes say have a caller-controlled callee: that is a tag error, not a refutation.
- **Separate use.** A wave-2 label is never used as gate evidence for the four T1 candidates.

## What a confirmation would allow (still a separate, preregistered step)
Moving the admin-callee Reentrancy pids (REEN_V10_*_ADM*, BENIGN_ADM*, `@typed.admin*`, `@call.admin*`) out of the Reentrancy
anchor set, or into their own tier. Then re-measure SmartBugs, Salzano and dfhl reach under the charter, with REE_V11_CEI_TOKEN
kept, since it alone reaches the SumerMoney exploit.
