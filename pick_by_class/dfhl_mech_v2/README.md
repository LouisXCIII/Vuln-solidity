# dfhl_mech_v2 - DeFiHackLabs (2016-2024) with the maintainers' own incident type

134 incidents with verified victim source (Sourcify API v2) and located exploited entry functions, out of 583 README
index lines dated 2016-2024 (553 PoCs matched, 215 with a `Vulnerable Contract` explorer address, 167 with Sourcify
source, 134 with an entry function the PoC calls). Mechanism = the README type (written by the DeFiHackLabs
maintainers) mapped with build_pick_v1.DHL_RX (verbatim copy in build.py): OtherLogic 102, AccessControl 13,
Reentrancy 12, CallToUnknown 6, IntegerOU 1. Sources in /home/user/dfhl_sources_sfy/ (not in git).

Rules:
* Only README lines and src/test directories dated 2016-2024 are read; the filter is on the raw line / directory name.
* NOT for scoring a model: the trainset uses these incidents as T1-EXPLOIT positives (build_pick_v1 src_dhl). It
  measures RULE reach on real exploits only.
* Shared incidents with dfhl_mech_v1 (assistant-read labels): class agreement 27 / 46 - v1 labels are not a substitute.

`run_measure.py run OUT` (production flags from rules_v11/env_prod.sh, ANCHOR_ORIGIN_ROOT=/home/user/dfhl_sources_sfy/),
`run_measure.py score OUT`.
