# CallToUnknown adjudication runbook → LOCAL agent

Branch `claude/confident-mendel-pqksv9`. Input: **`ADJUDICATE_ctu_worklist.jsonl`**
(654 unique families, consolidated from v1+v2 delegatecall mines + GOLD). One row per
family: `uid, source, file, abstract_sha256, confidence, proposed_label, action, gate,
tier, cl10`. The manifests carry provenance+hash only — **you materialize source locally**
from the pools (cgt/scrawld/scbench/fiesta/dfhl*) by `file`+`abstract_sha256`.

## Breakdown to work (worklist rebuilt to 609 after local triage f2ba35f)
| action | n | what to do |
|---|---|---|
| `GOLD_VERIFY_DEDUP` | 23 | BitBench 12 + DeFiHackLabs 11 — already gold. Just dedup vs protected/holdout/release_v2; keep. |
| `ADJUDICATE_POS` | 71 | confirm POSITIVE (→ GOLD) per rule A below. |
| `ADJUDICATE_NEG` | 317 | confirm NEGATIVE (→ verified SAFE) per rule B — this fixes neg-scarcity for PPV. |
| `REVIEW_WEAK` | 165 | triage; most are dup/non-mechanism → discard or downgrade. |
| `ADJUDICATE_CTU_VS_AC` | 33 | CGT swc=112 rows (27 VULN / 6 SAFE) bucketed AccessControl. Materialize; if delegatecall-to-untrusted → CTU, else keep AccessControl. Dedup vs `mined_delegatecall_cgt` by `addr`. |

**Protected exclusion already applied:** 78 `mined_delegatecall_actool` rows were removed
(ACToolBench = sealed_test_v1). Do NOT re-introduce ACToolBench-sourced rows into training.

## Rule A — confirm POSITIVE (CallToUnknown GOLD), non-LLM/manual
Label VULN only if ALL hold on materialized source:
1. a `delegatecall`/`callcode` executes to a target that is **attacker/param-controllable**
   (function param, or storage settable by non-privileged caller), AND
2. **no guard** on the path (no onlyOwner/onlyRole/initializer/`require(msg.sender==owner)`;
   watch non-standard modifiers the miner may have missed, e.g. `boardOnly`, `validAddress`
   is NOT an auth guard), AND
3. it is **not** standard upgradeable-proxy/diamond/library forwarding (that is SAFE-by-design).
Record evidence (PoC or explicit manual reasoning). Tool-firing alone ≠ TP.

## Rule B — confirm NEGATIVE (verified SAFE)
Label SAFE only if guard confirmed (owner/role/initializer) OR it is a standard proxy/diamond
forwarder to a vetted implementation. **Tool-silence ≠ SAFE.** These negatives are usable for
PPV/FP estimation; keep only property-/guard-verified ones.

## Must-do guardrails (same as the dataset rules)
- **Never open/parse/hash any holdout path** (HOLDOUT/holdout/test/SCONE/BlockBench/CVE-holdout),
  and do not touch `split_assignment.jsonl`.
- Dedup exact / normalized / address / abstract-hash **across all CTU sources + vs protected +
  release_v2 + holdout** before trusting any row.
- Non-LLM / independent for anything promoted to GOLD. No synthetic/injected. No LLM label as gold.

## Optional fetch (local only — cloud is Zenodo-IP-throttled)
- **Smart-LLaMA 379 manual delegatecall annotations = Zenodo record `13860344`** ("public").
  Expect heavy overlap with SmartBugs-wild (they extracted it from SmartBugs) → **dedup vs
  SmartBugs + holdout first**; value = the manual annotations on families you already hold.
- Liu et al. (arXiv 2501.02229) 97 "dangerous delegatecall" — Etherscan; smaller overlap.
- SKIP restricted Zenodo 7606610. LLM-SmartAudit/FORGE Code4rena already represented.

## Output back to cloud
Emit `ADJUDICATE_ctu_decisions.jsonl` (`uid, final_label, tier, evidence`) and report:
1. **CallToUnknown support after dedup**: #POS families (GOLD), #NEG families (verified), #weak kept.
2. whether Smart-LLaMA survived dedup and how many net-new POS it added.
Realistic ceiling: ~**99 POS** (23 GOLD + up to 76 adjudicated) + Smart-LLaMA survivors. The class
is intrinsically scarce (evidence in CTU_EXPANSION_2026-12-17.md) → plan **precision-coverage with
abstention**, do not force a 5k floor that does not exist in clean data.
