# SCOREBOARD - one fixed table, updated every research round

Same benchmarks, same classes, production flags (rules_v11/env_prod.sh).

**Deciding benchmark from 2026-12-15: dfhl_mech_v2** (LOCAL_RESULTS_FOR_CLOUD_2026-12-15.md section 5): SmartBugs, Salzano
and cve_v1 were used to develop the rules and label "can wrap" / taxonomy notions - dev only. **DAppSCAN is suspended**: the
protected sealed_test_v2 holds 85 DAppSCAN projects and its list is not on this machine, so the DAppSCAN numbers of G83-G87
(and the DAppSCAN functions read for them) may have touched it - to be checked on the dataset machine. A round that does not move this table did
not improve the system, whatever else it did. Model rows stay empty until a trained model is scored here.

## Label layer, F1 (P / R) - label_emit --report

| class | SmartBugs | cve_v1 | Salzano (secondary) | before G67 (legacy), SB / cve / Salzano |
|---|---|---|---|---|
| UnusedReturn [A] | .894 (.851/.940) | - | .841 (.774/.921) | .876 / - / .509 |
| Reentrancy [A] | .848 (.800/.903) [G88's .866 withdrawn 2026-12-15: candidate awaits gate] | - | .471 (.635/.375) | .341 / - / .072 |
| Reentrancy [H] (hook tier, CANDIDATE - no label) | .778 (**.913**/.677) | - | .407 (**.800**/.273) | |
| IntegerOU [A] | .760 (.655/.905) | .800 (.682/.967) | .138 (.281/.092) | .237 / .371 / .487 |
| AccessControl (A+B) | .553 (.500/.619) | .757 (.685/.846) | .281 (.224/.375) | .316 / .696 / .282 |
| Timestamp:BadRandomness | .526 (.370/.909) | - | (one class) .562 | .326 / - / .562 |
| DoS | .222 | - | .323 | |
| TOD | .421 | - | .007 | |
| CallToUnknown | no gold | .143 (.105/.222) [G87's .207 withdrawn 2026-12-15: candidate awaits gate] | no gold | - / .143 / - |
| DoSGas | no gold | - | no gold | |

## Real exploits, reach at the exploited entry function (production pipeline)

| benchmark | mechanism | anchor reach | label reach |
|---|---|---|---|
| dfhl_mech_v2 (human types, 134) | AccessControl (13) | **9 (.69)** [G87; 7 at G86; 3 with RULES_ACC_INTERPROC=0] | 1 (.08) |
| | Reentrancy (12) | 7 (.58) | 7 (.58) |
| | CallToUnknown (6) | 5 (.83) | 5 (.83) |
| | AccessControl, incidents NOT in v1 (6) | 2 [0 off] | |
| dfhl_mech_v1 (assistant-read, 63) | AccessControl (11) | 9 [7 off] | 5 |
| | CallToUnknown (5) | 3 [2 off] | 2 |

## Real exploits v2 + v2b (G89) - anchor at the exploited entry function, production pipeline, flag off -> on

dfhl_mech_v2b: 145 more incidents (victim INFERRED from PoC code; inference checked on v2's header victims: 22 / 23 on
CL10 mechanisms, .76 overall). v2 incidents were read while building the detectors (in-sample); v2b were not (out of sample).

| mechanism | v2 (in-sample) | v2b (out of sample) | v2 + v2b |
|---|---|---|---|
| AccessControl | 3 -> 9 / 13 | **7 -> 7 / 13** | 10 -> 16 / 26 |
| Reentrancy | 7 -> 7 / 12 | 5 -> **8** / 19 [G90] | 12 -> 15 / 31 |
| CallToUnknown | 5 -> 5 / 6 | 4 -> 4 / 5 | 9 -> 9 / 11 |
| TOD (+ maintainers' type slippage / sandwich) | type 4 / 5 (DF_SANDWICHABLE_SWAP 3) | 2 -> 2 / 3; type 2 / 5 (DF 0) | |

The data-flow family's AccessControl gain does NOT replicate out of sample (0 of 6 v2b misses). G90 (cross-contract stale
state): v2b Reentrancy 5 -> 8 - XSURGE unread (out of sample), Rari/Fei and Paribus diagnosed while fixing (semi in-sample). Reentrancy out of sample is
.26: the misses are cross-contract (Compound forks re-entered through another market while each market holds its own
lock), read-only, or in a contract the benchmark does not hold.

## Real exploits at the SYSTEM level with a control group (G92, dfhl_mech_v2/system_reach.py)

Unit: every verified contract at the PoC's rare addresses. Own = share of a mechanism's incidents whose system carries the
detector; control = share of the 203 OtherLogic (price / business-logic) incidents. Only lift > 1 is signal.

| detector | class | own | control | lift |
|---|---|---|---|---|
| DF_ARBITRARY_CALL | CallToUnknown | 7/11 .64 | .10 | **6.2** |
| DF_ACT_FOR_PARAM | AccessControl | 2/26 .08 | .02 | 3.9 |
| DF_STALE_EXPOSED | Reentrancy | 7/31 .23 | .06 | **3.5** |
| DF_THIRDPARTY_SPEND / DF_UNAUTH_MINT / DF_GUARDVAR_WRITE | AccessControl | .08-.27 | .03-.12 | 2.2-2.6 |
| DF_REENTRANT_HOOK | Reentrancy | 3/31 .10 | .04 | 2.2 |
| DF_READONLY_PRICE (G93) | Reentrancy, read-only | 2/6 read-only incidents | 1/203 | ~68 |
| DF_ERC777_SENDER (G94; G96 pointers) | Reentrancy | 7/31 .23 | .06 | 3.8 |
| DF_FLASH_UNLOCKED (G95) | Reentrancy | 2/31 .06 (Peapods, Barley) | 0/203 | - |
| Reentrancy, any detector | Reentrancy | **16/31 .52** [G96; 14 at G94, 10 at G93] | .19 | 2.8 |
| DF_UNAUTH_PAYOUT | AccessControl | 3/26 .12 | .22 | 0.5 (kept: entry-level reach veto) |
| DF_REENTRANT_TOKEN | Reentrancy | 2/31 .06 | .16 | 0.4 (removed) |

## Model (tier 3)

| benchmark | metric | value |
|---|---|---|
| - | - | no trained model scored on this machine yet |

History: 2026-12-14 baseline (after G86).
2026-12-15 G87: cve CallToUnknown F1 .143 -> .207 (DF_ARBITRARY_CALL labels); dfhl_mech_v2 AccessControl anchors 7 -> 9
of 13 (HPAY, Bazaar - found by reading those incidents, so in-sample); AccessControl label F1 unchanged everywhere.
Measured and NOT taken (user's call): DF_UNAUTH_MINT as a label - DeFi v2 AC labels 1 -> 4 of 13, F1 cve .757 -> .726,
Salzano .281 -> .272, DAppSCAN .108 -> .101.
2026-12-15 G88: Reentrancy [A] = old tier A OR DF_REENTRANT_HOOK: F1 SmartBugs .848 -> .866, Salzano .471 -> .490 (dev sets);
the hook tier alone has P .913 / .800 - the Reentrancy candidate for the agent-gold gate. dfhl_mech_v2 unchanged.
