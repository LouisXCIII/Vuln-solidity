# dfhl_v1 — a third corpus: confirmed DeFi exploits before 2025

## Why this exists

`ROOTCAUSE_LEDGER.md` **G9** established the limit that motivates it. `INT_V13_CHECK_ARITH` had the
best evidence any candidate in this project has produced — **5 new annotated functions from 5 distinct
audit directories**, five independent auditors on five unrelated projects agreeing — and it scored
**lift 0.6 on Salzano, worse than random**. `RESULTS_discrimination_v3.md` hit the same wall from the
opposite direction (macro-recall 0.430 inside DAppSCAN against a 0.125 floor; 0.180 on Salzano against
a 0.143 floor).

Conclusion: **stratifying a split by project inside one corpus is still internal validation.** With two
benchmarks, every candidate is decided by a single out-of-distribution number. A third independent
corpus is now a bigger lever on rule quality than another rule.

## Why this corpus in particular

Every label is a **confirmed exploit with an on-chain transaction** — not an auditor's opinion. On
DAppSCAN and Salzano a firing rule is arguably-a-false-positive until someone reads the case (charter
rule 3). Here it is not: the contract was actually drained.

Permitted: DeFiHackLabs **before 2025** is T1-EXPLOIT (`pick_by_class/HANDOFF.md:99`). From 2025 onward
it is on the never-read list (`HANDOFF.md:85`); `build_labels.py` refuses those directories and reports
how many it refused (24 of 83).

## What is here now

`build_labels.py` → `labels_pre2025.json`, built from the PoC files alone, no network:

| | |
|---|---:|
| pre-2025 PoC files | 596 |
| with a `// Vulnerable Contract :` header | 257 |
| **distinct victim contracts (chain + address)** | **248** |
| of those, with ≥1 function-level entry point | **91** |

Chains: bscscan 111, etherscan 105, arbiscan 12, basescan 7, polygonscan 6, optimism 4, ftmscan 2,
snowtrace 1. Etherscan V2 serves all of them from one key via `chainid`, which each row carries.

## What is missing, and two caveats recorded up front

**The victim source is not here.** It needs a verified-source fetch per address. That is the only
blocker; everything else is built.

**Caveat 1 — the entry point is not always the flaw.** The function the PoC calls is the attack entry
point; an exploit may call `deposit()` whose *callee* mis-accounts. These labels are sound for an
L2-style "did any anchor fire in the attacked function" and weaker for L1. Do not present them as
line-level ground truth.

**Caveat 2 — a correction.** An early read of this corpus suggested the Etherscan links carried
`#code Line261` anchors, which would have given line-level truth. Measured: **exactly 1 of 596** PoCs
has one. The `BEC_exp.sol` case that suggested it is the exception, not the pattern.

**Known gap.** 339 of 596 PoCs carry no `Vulnerable Contract` header. Their victim could be inferred
from the `// Attack Tx` reference or the README entry, at lower confidence. Not attempted: 248
high-confidence victims is already comparable to DAppSCAN's 948 files, and a corpus whose whole value
is that its labels are certain should not be padded with inferred ones.
