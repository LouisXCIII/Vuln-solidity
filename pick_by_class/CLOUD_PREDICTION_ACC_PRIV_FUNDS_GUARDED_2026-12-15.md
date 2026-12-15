# Prediction for the next AccessControl kit: PRIV_FUNDS on really guarded functions (cloud, 2026-12-15)

NOT FOR RATERS: keep this file and its numbers out of every batch folder and DEFINITIONS. Evidence: ROOTCAUSE_LEDGER G100. Valid
only for a kit sampled and rated AFTER this commit. Wave 2 (A13) is already rated, so it cannot test this.

## Item set
AccessControl items where ACC_V11_PRIV_FUNDS fires. Split, mechanically and before rating:
- **REAL_GUARD:** an access check against stored authority: an `only*` / guard modifier, `require(msg.sender == <state>)`,
  a role check. `msg.sender == tx.origin` does NOT count as a guard, and neither does `tx.origin == <state>`.
- **NO_GUARD:** everything else, including functions whose only check is `msg.sender == tx.origin`.

## Prediction (agreed plus third rater; UNSURE reported separately)
- P1: the VULN rate of REAL_GUARD items is at most 0.05.
- P2: it is lower than the VULN rate of NO_GUARD items (one-sided Fisher exact, p < 0.05).

## Decision, fixed now
- **Confirmed:** P1 and P2 hold, with at least 30 labelled REAL_GUARD items.
- **Refuted:** the REAL_GUARD VULN rate is 0.15 or more, or its one-sided 95% Clopper–Pearson lower bound is above 0.05.
- **Underpowered:** fewer than 30 labelled REAL_GUARD items.
- Anything else: inconclusive. No re-cut of the split after labels are seen.

## Caveat
DEF excludes "the admin could rug". A low rate is partly definitional. The informative part is the REAL_GUARD items rated VULN:
read each one and record which guard was bypassable.
