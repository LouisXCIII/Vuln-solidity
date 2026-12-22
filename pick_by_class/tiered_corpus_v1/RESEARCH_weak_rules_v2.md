# Weak labels, round 2: rule-level calibration (2026-12-22)

Tool: `calibrate_weak_rules.py` → `CALIBRATION_weak_rules.json`. Same 1,260-contract CGT ×
SmartBugs-wild overlap (clone-burned → no holdout leak), but per (tool, rule) instead of per DASP
category. Category totals mix precise rules with benign ones (slither `reentrancy-benign` is benign by
definition), so this checks whether high-precision subsets were hidden.

## Findings (conservative PPV@5% = upper-95% FPR)
| class | rule | TP/FP on overlap | PPV@5 / conservative | verdict |
|---|---|---|---|---|
| **CTU** (CGT buckets SWC-112 under AC) | slither `controlled-delegatecall` | 4 / 0 | 1.00 / 0.69 | **queue** |
| AccessControl | smartcheck `SOLIDITY_TX_ORIGIN` | 10 / 7 | 0.75 / 0.59 | queued already |
| AccessControl | slither `tx-origin` / mythril `Use of tx.origin` | 3/3, 8/21 | 0.68 / 0.42, 0.45 / 0.34 | overlaps tx.origin queue |
| **DoS** | smartcheck `SOLIDITY_TRANSFER_IN_LOOP` | 19 / 7 | 0.33 / 0.19 | **queue** (only live DoS signal) |
| DoS | everything else (GAS_LIMIT_IN_LOOPS, calls-loop, callstack) | — | ≤0.07 | drop |
| TOD | securify `TODTransfer` | 29 / 4 | 0.27 / 0.13 | later (big pool, low P) |
| Reentrancy | best = securify `DAO`; slither `reentrancy-eth` only 0.10 | 11/8, 20/41 | ≤0.29 / ≤0.17 | **still noise** |
| UnusedReturn | mythril `Unchecked CALL return value` | 32 / 8 | 0.43 / 0.28 | weak, abstain |
| IntegerOU | smartcheck ARRAY_LENGTH / DIV_MUL / VAR, mythril underflow | many / 0 | 1.00 / ≤0.30 | **not trustworthy** (see below) |

## What changed vs the category-level pass
- **Reentrancy is genuinely noise even rule-level.** The independent ScBench gold agrees (tool FPR
  ~0.1–0.2 is intrinsic). Reentrancy training signal must come from gold/agent-gold/on-chain only.
- **DoS has one real signal:** "transfer in loop" (SWC-113: one failing recipient blocks the loop) —
  hidden at category level by the noisy gas-limit rule (52 TP / 221 FP).
- **controlled-delegatecall is CTU, not AC** — and it is the cleanest weak rule found (4/0).
- **IntegerOU: gold is the problem, not the tools.** Many rules show 0 FP, but CGT IntegerOU is a
  *property* label (local measured ~12% exploitable) and rules like `SOLIDITY_VAR`/`DIV_MUL` track
  old-compiler code (confounding). Re-calibrate IntegerOU against the **SMT/VeriSmart-witnessed** set
  (240) instead of CGT before using any IntegerOU weight.

## Queues built (`build_rule_queue.py`, addresses only)
- `ADJUDICATE_ctu_delegatecall_queue.jsonl` — **72 families, expected ~49–72 real CTU.** These are
  real (non-mutant, non-enrich) CTU — exactly what CTU train and **val (currently 0)** lack. To put
  any in val, remove its family from train (family-disjoint).
- `ADJUDICATE_dos_transfer_loop_queue.jsonl` — **575 families, expected ~109–189 real DoS** —
  restores real DoS train signal after v2 drops tool-only DoS positives.
- Both have `VICTIMS_*_for_fetch.jsonl` for `fetch_etherscan_victims.py`. Train/val only (in
  SmartBugs-wild), not holdout. Dedup vs protected; agent-gold → human-review sample for gold.

## Caveats
Small n on the precise rules (4/0, 19/7) → wide CIs; calibrate on the first ~50 adjudicated items
and stop a queue early if precision falls well below the estimate. CGT overlap is CGT-selected.
