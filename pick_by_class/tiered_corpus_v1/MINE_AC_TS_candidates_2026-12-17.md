# AC-positive & Timestamp-negative candidate mining — 2026-12-17

Fills the two structural gaps flagged in TIERING_allclass.md (AccessControl POS-THIN,
Timestamp NEG-STARVED). `mine_ac_timestamp_v1.py` over all non-holdout pools. Output is
**SILVER-MECH candidates for local adjudication — NOT labels.** Measured precision by
hand-labelling a 15-row sample of each (honest, not a claim of GOLD):

| manifest | rows | hand-measured precision | verdict |
|---|---:|---|---|
| `ENRICH_timestamp_neg_candidates.jsonl` | 1192 | **~70%** (benign `timestamp`/`now` only recorded in assignment/event/return) | usable adjudication input for the neg-starved class |
| `ENRICH_accesscontrol_pos_candidates.jsonl` | 500 | **~25–35%** | **weak** — mechanical mining cannot resolve this gap |

## Why AC-positive mining tops out ~30% (honest)
`owner = msg.sender` is dominated by **old-style named constructors** (`function Ownable()`,
`Owned()`, `RoundToken()`…) which are legitimate, not vulns — and the snippet alone cannot
distinguish a constructor from the **Rubixi-style renamed-constructor bug** (function name ≠
contract name → anyone can call → real AccessControl vuln) without checking the contract name.
Guards also appear as `assert(msg.sender==owner)` and inline `if(msg.sender==owner)` that regex
keeps missing. The filters applied (custom-modifier guard, comment-strip, constant-getter,
initializer/inline-guard, contract-name constructor skip) raised precision but ~2/3 of positives
remain constructors/guarded. **This gap needs local semantic adjudication**, not a cloud regex:
resolve constructor-vs-vuln by function-name-vs-contract-name, and measure exploitability.
RETRACTED recommendation: an earlier draft suggested sampling FORGE-AccessControl (6124) as a
better GOLD-AC source. Local measured **FORGE-AC precision = 0.03** → FORGE is NOT usable for AC
positives. The realistic AC-positive pool is: adjudicate these ~500 mined candidates (~30% →
~150 real) + the CGT 53 verified-VULN. AC-positive is a genuine scarcity like CallToUnknown.

## Timestamp-negative (~70%) — the usable one
Benign rule: `block.timestamp`/`now` present but NOT in any conditional/comparison/arithmetic/
randomness and not a deadline/lock variable → the value is merely recorded. Remaining ~30% error
is mostly SafeMath `.sub()/.div()` elapsed-time accounting (view) that slips the arithmetic
filter. Adjudicate before promoting to verified-SAFE (tool/mechanism silence ≠ SAFE); but this
is a real starting pool to fix Timestamp's 1-negative problem.

## Guardrails
No holdout path opened; `split_assignment.jsonl` untouched. Family-dedup by header+body abstract
hash. Provenance+hash only (cgt/nssc redistributable; others label+hash). All rows
`split=quarantine`, gates: adjudicate + family-dedup-vs-protected + mechanism≠TP / silence≠SAFE.
