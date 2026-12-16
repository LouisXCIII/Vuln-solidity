# adjudication_cve_v1 — blind human class-adjudication of CVE positives

Purpose: raise **class-confirmed gold** from the 457 CVEs whose positivity is
human-attested (a CVE id was issued for a real deployed contract) but whose CL10 class
is machine-assigned (`automatic_rule`). A human confirms the class → the row becomes
class-confirmed gold for that class.

**Charter:** the machine class is HIDDEN (only in `sealed_key.jsonl`), never shown in
`packets_index.jsonl`. Claude does NOT fill these. Only a human assigns the class.
No LLM/tool label becomes gold. No third-party contract source is committed — each
packet references the local `.sol` path + function span; the human reads it locally.

## Contents
- `packets_index.jsonl` — 457 blind packets: {uid, priority, local_source, span, function, cl10_choices}.
- `sealed_key.jsonl` — SEALED: {uid → cve_id, machine_cl10, swc, cwe, source_path, span}.
- `adjudications_TEMPLATE.jsonl` — fill {uid, label∈VULN|SAFE|UNSURE, cl10, justification}.
- `manifest.json` — counts + sealed-key hash.

## Priority
- **A (25)** machine-class ≠ IntegerOU → the only ones that can raise BOTTLENECK-class
  gold (mostly AccessControl: setOwner/mintToken/owned; 1 Reentrancy; some weak-random →
  likely OtherLogic). Do these first.
- **B (432)** machine-class IntegerOU → old (2018) ERC20 overflow CVEs. Confirming them
  balloons IntegerOU gold but is low-relevance to a modern (≥0.8) detector and does
  nothing for the bottleneck classes. Lower priority.

## Honest expected yield
Even fully adjudicated, realistic bottleneck-class gain is ~15 AccessControl + ~1
Reentrancy + a few CallToUnknown. This does NOT close the gap to 149/class; it is a
modest, legitimate top-up. The real lever remains the learned selector + the blind
prevalence holdout.

## Score back
Join `adjudications_*.jsonl` to `sealed_key.jsonl`; rows adjudicated VULN with a
confirmed cl10 become class-confirmed gold and are appended to consolidated_v1 with
`label_state=confirmed`, `class_source=human_adjudication`.
