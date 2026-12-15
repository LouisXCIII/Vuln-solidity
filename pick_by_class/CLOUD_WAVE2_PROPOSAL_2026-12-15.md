# Wave 2 of the agent-label program: proposal from the cloud session (2026-12-15)

This is a proposal, not a prereg addendum. It emits no label and touches no gold. If adopted, the local or formal session writes
it as a dated addendum to `pick_by_class/agent_labels_v1/PREREG_agent_labels_v1.md` **before** any wave-2 pool is built.

## 0. Why only four classes carry agent labels today
PREREG §1: wave 1 is IntegerOU, TOD, Timestamp and UnusedReturn, because their QC items already exist in agent_gold_v1_480 dev.
Wave 2 (Reentrancy, AccessControl, DoS) "needs its own QC source and is added by addendum". CallToUnknown and DoSGas are in no
wave. So the A8 model results cover four classes because the program has not started the others, not because they failed.

## 1. Classes proposed for wave 2
| class | rater definition | status |
|---|---|---|
| Reentrancy | `human_gold_v1/build_kit.py` DEF (SWC-107) | ready |
| AccessControl | DEF (OWASP SC01, SWC-105/106/115/124) | ready |
| CallToUnknown | DEF added at d8506c0 (SWC-112, strict) | ready |
| DoS | DEF (SWC-113/128) | ready |
| DoSGas | no definition | out of wave 2 until a definition is written and frozen |

## 2. QC source: the blocker
Wave 1 QC = agreed items of the class from agent_gold_v1_480 **dev**, 47–59 per class, VULN and SAFE, gate 0.85 per batch.
Wave 2 needs the same: about 45 or more items per class, with both VULN and SAFE, whose labels are not decided by the raters
being checked.

### 2a. Primary proposal (only the local machine can count it)
Use the dev split of the existing agreed gold kits (714, v2_66, human_gold_v3, v4, v5) for Reentrancy, AccessControl,
CallToUnknown and DoS. Split dev/hold by family exactly as was done for 480. Then:
- dev = QC only;
- hold stays evaluation-only;
- QC items are removed from every evaluation, as PREREG §4 already requires.

Count per class, before building anything: agreed VULN and agreed SAFE in the dev half. A class with fewer than about 45 QC
items, or with no SAFE items, is not started. It is reported as "no QC source", not run on a smaller QC.

### 2b. Exploit-confirmed VULN items (measured here; supplementary only)
These are the exploited entry functions of DeFiHackLabs 2016–2024 (dfhl_mech_v2 + v2b; sources in Sourcify; functions of at
most 6,000 characters):

| class | incidents | exploited entry functions | incidents usable |
|---|---|---|---|
| Reentrancy | 31 | 84 | 31 |
| AccessControl | 26 | 43 | 25 |
| CallToUnknown | 11 | 13 | 11 |
| DoS | 1 | 3 | 1 |

Why they cannot be the QC on their own:
1. **VULN only.** A rater that always answers VULN would pass.
2. **Labels hold per incident, not per function.** The PoC's entry function is not always the defective one (Bizness has
   3 entries). Function-level truth needs a reading, so the usable count is about one item per incident.
3. **Memorisation.** Famous exploits may be known to the raters, which would inflate QC agreement.
4. **Already used.** These incidents are T1-EXPLOIT positives in the trainset and are excluded from the pools (DHL). They were
   also dev for the cloud DF anchors.

Allowed use: an extra VULN-only QC strand, reported **separately** (recall on known exploits). It is never pooled with 2a and
never used to pass the 0.85 gate.

## 3. Pool (as PREREG §2, plus one stratum)
- A and B as in wave 1. The smartscan rule cache (`out/ss_rules.jsonl.gz`) already holds the v10 findings of every class, so
  the B rule-hit supply for the wave-2 classes can be counted without re-running the analyzer.
- **New stratum B_df_anchor** (proposed): functions where a cloud data-flow anchor of the class fires and no v10 rule of the
  class fires. The anchors are pids in `acc_interproc_anchor.KEEP`, via `acc_interproc_anchor.file_anchors(path, text)`.
  Classes come from `VULN_TYPE`; the remaining DF pids are AccessControl.
  - Why: they reach exploited systems the v10 rules miss. System level, Reentrancy family 16/31 vs control 38/203.
    Entry level, v2b AccessControl 7/13, Reentrancy 8/19, CallToUnknown 4/5 (`system_reach.json`, `ROOTCAUSE_LEDGER` G84–G96).
    This is the stratum most likely to raise the VULN rate of the pool beyond what v10 finds.
  - Cap: at most 20% of B, like the site-silent stratum, so the pool does not become a picture of one detector.
  - **Circularity rule:** agent labels on B_df_anchor items are never evidence in the gate of the four T1 candidates
    (DF_ARBITRARY_CALL, DF_REENTRANT_HOOK, DF_STALE_EXPOSED, DF_READONLY_PRICE). That gate keeps its own fresh, preregistered
    sample (`CLOUD_CANDIDATES_T1_FOR_LOCAL_2026-12-15.md`).
- Supply hint, Zellic D2 sample (1,991 Solidity contracts, not deduplicated against protected sets; counting only): the four T1
  candidates alone fire 98 times in 65 contracts (vendored files included). All DF anchors together fire more. Expect tens per thousand contracts, not
  hundreds.

## 4. Things to decide before building (the user's or formal peer's call)
1. Is QC source 2a large enough per class? Counts come from the local machine.
2. Is DoS in wave 2? Its exploit evidence is 1 incident, so its QC depends entirely on 2a.
3. Is B_df_anchor adopted, and with which cap?
4. Does the wave-1 training recipe (A6), comparators and worst-seed rule carry over unchanged? The proposal says yes, frozen
   before any wave-2 model is trained.

## 5. What this proposal does not do
- It reads no gold.
- It changes no rule, label, threshold or the wave-1 results.
- It does not use msc, CVE or the Zellic sample for gate or holdout. Those wait for the formal dedup against `hashes_v1.tsv` and
  the protected sets.
