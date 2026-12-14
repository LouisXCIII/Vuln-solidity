# SCOREBOARD - one fixed table, updated every research round

Same benchmarks, same classes, production flags (rules_v11/env_prod.sh). A round that does not move this table did
not improve the system, whatever else it did. Model rows stay empty until a trained model is scored here.

## Label layer, F1 (P / R) - label_emit --report

| class | SmartBugs | cve_v1 | Salzano (secondary) | before G67 (legacy), SB / cve / Salzano |
|---|---|---|---|---|
| UnusedReturn [A] | .894 (.851/.940) | - | .841 (.774/.921) | .876 / - / .509 |
| Reentrancy [A] | .848 (.800/.903) | - | .471 (.635/.375) | .341 / - / .072 |
| IntegerOU [A] | .760 (.655/.905) | .800 (.682/.967) | .138 (.281/.092) | .237 / .371 / .487 |
| AccessControl (A+B) | .553 (.500/.619) | .757 (.685/.846) | .281 (.224/.375) | .316 / .696 / .282 |
| Timestamp:BadRandomness | .526 (.370/.909) | - | (one class) .562 | .326 / - / .562 |
| DoS | .222 | - | .323 | |
| TOD | .421 | - | .007 | |
| DoSGas, CallToUnknown | no gold | 9 gold (one contract) | no gold | |

## Real exploits, reach at the exploited entry function (production pipeline)

| benchmark | mechanism | anchor reach | label reach |
|---|---|---|---|
| dfhl_mech_v2 (human types, 134) | AccessControl (13) | 7 (.54) [3 with RULES_ACC_INTERPROC=0] | 1 (.08) |
| | Reentrancy (12) | 7 (.58) | 7 (.58) |
| | CallToUnknown (6) | 5 (.83) | 5 (.83) |
| | AccessControl, incidents NOT in v1 (6) | 2 [0 off] | |
| dfhl_mech_v1 (assistant-read, 63) | AccessControl (11) | 9 [7 off] | 5 |
| | CallToUnknown (5) | 3 [2 off] | 2 |

## Model (tier 3)

| benchmark | metric | value |
|---|---|---|
| - | - | no trained model scored on this machine yet |

History: 2026-12-14 baseline (after G86).
