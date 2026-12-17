# DoSGas (SWC-128) adjudication runbook → LOCAL agent

Branch `claude/confident-mendel-pqksv9`. Input: **`ADJUDICATE_dosgas_worklist.jsonl`** (936 rows).
Parallel to the CTU runbook. SWC-128 = **block-gas-limit DoS**: an operation whose gas cost
grows with state an attacker can grow (unbounded loop over a growable array/mapping-keys, or an
external call inside such a loop) so the function eventually exceeds the block gas limit and
becomes uncallable. Manifests are provenance+hash only — materialize source locally.

## Breakdown
| action | n | what to do |
|---|---|---|
| `GOLD_VERIFY_DEDUP` | 331 | **Gas Gauge** fuzzer out-of-gas witnesses (runtime-confirmed) — strongest DoSGas evidence. Dedup vs protected/holdout/release_v2 by `addr`; keep. **GPL-3.0 → provenance+hash only, no source redistribution.** |
| `ADJUDICATE_DOSGAS_VS_DOS` | 31 | CGT `swc=128` bucketed DoS. Tagged: **11 gas-limit-loop → likely DoSGas**, 16 nest-call → likely NOT SWC-128, 4 generic → confirm. Resolve on source. |
| `REVIEW_WEAK_NEG` | 571 | Gas Gauge rows with no fuzzer witness. **Fuzzer-silence ≠ SAFE** — needs manual bounded-gas confirmation before any SAFE use. |
| `BULK_MECHANISM_FILTER` | 3 | pointers to the weak tool/LLM masses (sbwild smartcheck 11,505; mined GAS_006 1,300; FORGE CWE 215). |

## Rule — confirm POSITIVE (DoSGas), non-LLM/manual
Label VULN only if the function has an **unbounded loop over state an unprivileged caller can
grow** (push to a public array, enroll in a mapping iterated by a stored key-list, etc.) OR an
**external call inside such a loop**, AND no cap/pagination bounds the iteration. A fixed-bound
loop, an owner-only grower, or a view function is NOT DoSGas. Gas Gauge GOLD already has a
runtime witness; for CGT/weak rows require the mechanism explicitly. Tool/LLM label alone ≠ TP.

## Bulk weak handling (do NOT adjudicate 13k row-by-row)
For each `BULK_MECHANISM_FILTER` pointer: run the unbounded-loop mechanism filter over the
manifest's families, family-dedup, then **sample-adjudicate** (e.g. 50–100) to estimate the
filter's precision. Promote only the mechanism-passing families, and only to SILVER (weight by
measured precision), never GOLD from a tool/LLM label. FORGE stays ≤0.1 weight unless re-adjudicated.

## Guardrails (same as CTU)
- Never open/parse/hash any holdout path (HOLDOUT/holdout/test/SCONE/BlockBench/CVE-holdout);
  do not touch `split_assignment.jsonl`.
- `gasless_send` (11 BitBench rows) is **DoS, not DoSGas** — do not pull into this class.
- Dedup exact/normalized/address/abstract-hash across DoSGas sources + vs protected + release_v2
  + holdout before any support count. Non-LLM for GOLD. No synthetic/injected.

## Output back to cloud
Emit `ADJUDICATE_dosgas_decisions.jsonl` (`uid, final_label, tier, evidence`) and report DoSGas
support after dedup: #GOLD-runtime families surviving, #CGT reconciled to DoSGas, #weak-bulk
families promoted at what weight. Realistic positive backbone ≈ **331 Gas Gauge + ~11 CGT
gas-limit** (much healthier than CTU); binding constraint is protected/holdout dedup of the Gas
Gauge families and the blind holdout alert-count (299/528), not train support.
