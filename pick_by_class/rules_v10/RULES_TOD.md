# RULES v10 — TOD (in progress, 2026-12-07)

## Labels behind the measurement
399 TOD positive rows (after exclusions): audit Sherlock 163, Code4rena 35, FORGE 31, pairs_v3 15 (TOD-core) and **Erebus 155
(T1-EXPLOIT-aux)**. Erebus rows are router/aggregator functions that took part in MEV transactions (1inch `unoswap` with `minReturn`,
0x `trade` with `_deadline`, `uniswapV3SwapCallback`): they mark involvement, not a statically visible TOD defect. Rules are evaluated on
TOD-core; Erebus is reported separately. Proposal to the user: do not use Erebus rows as TOD positives for training.
Audit titles (254/258 matched in audit_findings_all.json): slippage/min-out 82, front-run of a specific operation 45, deadline 19,
price/oracle manipulation 7, first depositor/inflation 5, other 99 (contains non-TOD findings: label noise from title mapping).

## Tool survey (rule_sources/, Slither local)
Securify2 tod-amount / tod-receiver / tod-transfer (classic SWC-114: amount/receiver/condition of an Ether transfer depends on storage
another public function writes); 4naly3er lackSlippage, includeTimestampAtDeadline, frontRunnableInitializer, approve0first; Semgrep
no-slippage-check (Uniswap v2/v3); Aderyn block_timestamp_deadline; Sailfish (paper) hazardous access on function pairs.

## Step 1: DeFi TOD (tod_t6_definition.py) hooked into the analyzer under RULES_V10
| | recall dev | recall hold | precision dev | precision hold |
|---|---|---|---|---|
| v9 (tod_v2 T1-T5) | 0.03 | 0.02 | 0.47 | 0.50 |
| v10 = T1-T5 + TOD_DEFI_* | 0.24 | 0.22 | 0.26 | 0.24 |
| v10, TOD-core only | 0.29 | 0.23 | | |
| v10, Erebus only | 0.17 | 0.22 | | |
Per rule (dev TP/FP; hold TP/FP): ZERO 7/7, 6/4; DEADLINE 5/4; T5 5/5, 1/1; NODEADLINE 16/39, 10/13; NOBOUND 12/41, 9/31; SPOT 6/26, 7/13;
CALLEE 8/31, 2/38; 4626 0/12, 3/23; 4626ENTRY 0/6, 3/2.
Slippage titles on dev: 14/32 detected; misses = labelled function has no AMM call (9, label granularity), AMM call in a callee or another
contract (7), min parameter present but ineffective (6, semantic).

## Next
TOD-01 writer→reader pairs (Securify2 TOD*, Sailfish) for the 45 "front-run of a specific operation" titles; then drop/demote
4626/4626ENTRY/CALLEE (precision ≤ 0.2).
