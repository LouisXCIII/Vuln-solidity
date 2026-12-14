# dfhl_mech_v1 - a mechanism-labelled DeFi exploit benchmark (DeFiHackLabs before 2025)

Why: the yardstick (rules_v11/YARDSTICK_2026-12-11.md) needs a benchmark whose labels are real DeFi exploits
WITH their mechanism. dfhl_v1 has the exploited entry functions but no class; SmartBugs and cve_v1 are curated /
CVE-era code. This file gives each pre-2025 incident whose exploited functions are located in the verified source
(63 incidents) the mechanism the attack used.

How the labels were made - read this before using them:
- Only DeFiHackLabs PoCs dated before 2025 were read (2025+ is on the never-read list). The README incident titles
  that build_pick_v1 uses (u1/dhl_readme_titles.json) are not on this machine and the repository history is not in
  this clone, so the titles were NOT used.
- Each label comes from reading the PoC - the attacker's code - never from the project's rules on the victim.
  `label_source` = 'poc-comment' (the PoC author's own words, 21) or 'poc-code' (what the PoC does, 42), and
  `evidence` quotes it. `labeller` says it: the assistant read them; they are NOT human-verified.
- When the PoC does not show the mechanism the row is 'Unclear' (11); a compromised-key incident is 'Excluded' (1).
- Mechanism -> CL10 follows the project's own mapping (build_pick_v1.DHL_RX): Reentrancy, IntegerOU (incl. a
  truncating cast), AccessControl, CallToUnknown (caller-supplied contract called by the victim), BadRandomness ->
  Timestamp; PriceManipulation, BusinessLogic and Precision -> OtherLogic (no CL10 head).

Counts: AccessControl 11, Reentrancy 7, CallToUnknown 5, IntegerOU 2, Timestamp 1, OtherLogic 25 (price
manipulation 11, business logic 12, precision 2), Unclear 11, Excluded 1.

Caveats: the gold FUNCTION is the PoC's entry point, which is not always where the defect is (EFLeverVault's defect
is its flash-loan callback, the entry is withdraw; SwarmMarkets' is another contract's mint). Small n per class.
Use it for REACH and class confusion on real exploits, not for a precise per-class precision.

Files: dfhl_mech_v1.json (the labels), run_rules.py (runs the production pipeline on the victim files), measure.py
(per-class recall of label_emit, full and tier A, and which other classes land on the exploited functions).
