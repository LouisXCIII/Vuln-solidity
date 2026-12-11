# Yardstick decision (2026-12-11) - which benchmark measures what

Decided once, before further rule work (charter: decide in the metric's unit; measure on two benchmarks).
Evidence: ROOTCAUSE_LEDGER G58, G65-G75.

The project's labels mean "vulnerable" - the mechanism present AND exploitable - with "mechanism present
but safe" hard negatives (PLAN_DATASET) and a T1-EXPLOIT tier. The benchmarks do not share that meaning:

| benchmark | what its gold means | role |
|---|---|---|
| SmartBugs-curated (numbers only) | one curated mechanism per contract, by category directory | PRIMARY precision / recall |
| cve_v1 (readable) | the function a CVE was filed for; incomplete (other real bugs unlabeled, G52/G71), and admin-only overflows count only where a CVE exists (G74) | PRIMARY, read FPs before concluding |
| DeFiHackLabs < 2025 (dfhl_px) | the entry functions of real exploits; no class | PRIMARY for REACH and as a VETO: a context gate that drops real exploits may grade a label, never remove it (G75) |
| Salzano (numbers only) | lint-like: any raw arithmetic, any loop, any block value | SECONDARY - agreement with a lint notion |
| DAppSCAN (readable) | what each auditor chose to report, only in audits that looked for the class (G58) | SECONDARY - scoped (leave-one-out) agreement with auditor notions |

Rules for a change:
1. Precision and recall are reported on BOTH primary precision benchmarks (SmartBugs, cve_v1) where the class
   has gold; a change ships only if it does not reverse on the second one.
2. Any gate that removes labels must also keep the real exploited functions (dfhl): measured keep rate is
   reported; below ~0.9 the gate may only GRADE (tier A / B), as label_emit now does.
3. Salzano and DAppSCAN are always printed, labelled "agreement", and a loss there caused by their label
   semantics (counted, as in G71/G74) does not block a change; an unexplained loss does.
4. Precision by reading (DAppSCAN, cve) is reported separately from precision against gold, with who read it.
