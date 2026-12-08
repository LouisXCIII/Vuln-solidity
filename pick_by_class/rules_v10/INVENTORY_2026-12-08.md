# Inventory: rule sets, CVEs, real attacks, paper rules (2026-12-08)

Numbers: function level vs human rows of the expanded trainset; TP/FP on dev (folds 0-2) and hold (folds 3-4); project context on.

## 1. Project rules (analyzer v9 + RULES_V10), every pattern id that fired

| class | rule | dev TP/FP | hold TP/FP | precision dev / hold |
|---|---|---|---|---|
| AccessControl | ACC_OWN | 6/2 | 2/1 | 0.75 / 0.67 |
| AccessControl | ACC_V10_SETTER | 5/8 | 3/10 | 0.38 / 0.23 |
| AccessControl | ACC_V10_OBJ | 4/3 | 3/12 | 0.57 / 0.20 |
| AccessControl | ACC_003 | 2/4 | 5/2 | 0.33 / 0.71 |
| AccessControl | ACC_V10_ACVAR | 4/3 | 0/5 | 0.57 / 0.00 |
| AccessControl | ACC_V10_FROM | 1/7 | 2/8 | 0.12 / 0.20 |
| AccessControl | ACC_015 | 0/5 | 2/6 | 0.00 / 0.25 |
| AccessControl | ACC_MINT | 0/2 | 2/6 | 0.00 / 0.25 |
| AccessControl | ACC_V10_CALLBACK | 1/9 | 0/7 | 0.10 / 0.00 |
| AccessControl | ACC_INITLIB | 1/0 | 0/0 | 1.00 / - |
| AccessControl | ACC_SET | 0/1 | 1/1 | 0.00 / 0.50 |
| AccessControl | ACC_SD | 0/0 | 1/0 | - / 1.00 |
| AccessControl | ACC_MODNOP | 0/2 | 0/0 | 0.00 / - |
| CallToUnknown | CTU_003 | 5/7 | 2/5 | 0.42 / 0.29 |
| CallToUnknown | CTU_007 | 1/14 | 0/5 | 0.07 / 0.00 |
| CallToUnknown | CTU_002 | 1/377 | 0/303 | 0.00 / 0.00 |
| CallToUnknown | CTU_008 | 0/9 | 1/9 | 0.00 / 0.10 |
| CallToUnknown | CTU_006 | 0/20 | 0/20 | 0.00 / 0.00 |
| CallToUnknown | CTU_009 | 0/6 | 0/2 | 0.00 / 0.00 |
| CallToUnknown | CTU_010 | 0/31 | 0/13 | 0.00 / 0.00 |
| DoS | DOS_V10_PUSH_OTHER | 26/195 | 10/162 | 0.12 / 0.06 |
| DoS | DOS_V10_PUSH_ADMIN | 18/138 | 13/86 | 0.12 / 0.13 |
| DoS | DOS_003 | 9/76 | 9/59 | 0.11 / 0.13 |
| DoS | DOS_D2 | 3/4 | 3/6 | 0.43 / 0.33 |
| DoS | DOS_V10_TOKEN_RCV | 4/38 | 1/35 | 0.10 / 0.03 |
| DoS | DOS_005 | 2/13 | 2/14 | 0.13 / 0.12 |
| DoS | DOS_D3 | 1/3 | 3/1 | 0.25 / 0.75 |
| DoS | DOS_V10_PUSH_USER | 2/4 | 0/5 | 0.33 / 0.00 |
| DoS | DOS_D1 | 2/3 | 0/0 | 0.40 / - |
| DoS | DOS_001 | 0/2 | 2/1 | 0.00 / 0.67 |
| DoS | DOS_002 | 0/2 | 0/0 | 0.00 / - |
| DoS | DOS_006 | 0/1 | 0/0 | 0.00 / - |
| DoSGas | GAS_006 | 6/132 | 2/100 | 0.04 / 0.02 |
| DoSGas | GAS_G1 | 5/25 | 0/17 | 0.17 / 0.00 |
| DoSGas | GAS_005 | 2/33 | 1/37 | 0.06 / 0.03 |
| DoSGas | GAS_002 | 1/173 | 2/127 | 0.01 / 0.02 |
| DoSGas | GAS_G2 | 0/0 | 0/1 | - / 0.00 |
| IntegerOU | INT_011 | 154/10 | 99/24 | 0.94 / 0.80 |
| IntegerOU | INT_009 | 46/102 | 26/113 | 0.31 / 0.19 |
| IntegerOU | INT_008 | 28/10 | 13/8 | 0.74 / 0.62 |
| IntegerOU | SEM_INT | 9/720 | 10/691 | 0.01 / 0.01 |
| IntegerOU | INT_003 | 11/50 | 3/52 | 0.18 / 0.05 |
| IntegerOU | INT_002 | 4/35 | 0/68 | 0.10 / 0.00 |
| Reentrancy | REEN_V10_R1 | 20/141 | 11/170 | 0.12 / 0.06 |
| Reentrancy | REEN_V10_BENIGN | 6/39 | 2/38 | 0.13 / 0.05 |
| Reentrancy | REEN_V10_R1_ADM | 1/46 | 5/30 | 0.02 / 0.14 |
| Reentrancy | REEN_V10_R3 | 2/9 | 3/3 | 0.18 / 0.50 |
| Reentrancy | REEN_V10_CALLONLY | 3/38 | 1/24 | 0.07 / 0.04 |
| Reentrancy | REEN_V10_BENIGN_ADM | 1/11 | 1/11 | 0.08 / 0.08 |
| Reentrancy | REEN_V10_R1_OWN | 1/18 | 1/14 | 0.05 / 0.07 |
| Reentrancy | REEN_V10_R2_ADM | 1/3 | 0/7 | 0.25 / 0.00 |
| Reentrancy | REEN_V10_R2 | 1/10 | 0/10 | 0.09 / 0.00 |
| Reentrancy | REEN_V10_R3_OWN | 1/2 | 0/0 | 0.33 / - |
| Reentrancy | REEN_014 | 0/1 | 1/3 | 0.00 / 0.25 |
| Reentrancy | REEN_V10_BENIGN_OWN | 0/9 | 0/2 | 0.00 / 0.00 |
| Reentrancy | REEN_V10_R1_ADM_OWN | 0/7 | 0/2 | 0.00 / 0.00 |
| Reentrancy | REEN_013 | 0/1 | 0/0 | 0.00 / - |
| Reentrancy | REEN_V10_BENIGN_ADM_OWN | 0/2 | 0/0 | 0.00 / - |
| Reentrancy | REEN_V10_MODORDER | 0/0 | 0/3 | - / 0.00 |
| Reentrancy | REEN_V10_R2_ADM_OWN | 0/0 | 0/1 | - / 0.00 |
| TOD | TOD_DEFI_NODEADLINE | 16/38 | 10/13 | 0.30 / 0.43 |
| TOD | TOD_DEFI_NOBOUND | 12/42 | 9/31 | 0.22 / 0.23 |
| TOD | TOD_DEFI_ZERO | 7/7 | 6/5 | 0.50 / 0.55 |
| TOD | TOD_DEFI_SPOT | 6/26 | 7/14 | 0.19 / 0.33 |
| TOD | TOD_DEFI_CALLEE | 9/35 | 2/39 | 0.20 / 0.05 |
| TOD | TOD_DEFI_DEADLINE | 6/4 | 0/0 | 0.60 / - |
| TOD | TOD_T5 | 5/5 | 1/1 | 0.50 / 0.50 |
| TOD | TOD_DEFI_4626ENTRY | 1/7 | 3/3 | 0.12 / 0.50 |
| TOD | TOD_T5D | 2/1 | 1/2 | 0.67 / 0.33 |
| TOD | TOD_DEFI_4626 | 0/12 | 3/25 | 0.00 / 0.11 |
| TOD | TOD_T1 | 0/0 | 1/0 | - / 1.00 |
| TOD | TOD_T2 | 0/1 | 0/0 | 0.00 / - |
| TOD | TOD_T3 | 0/2 | 0/0 | 0.00 / - |
| Timestamp | TIME_001 | 88/334 | 50/261 | 0.21 / 0.16 |
| Timestamp | TIME_003 | 17/270 | 14/243 | 0.06 / 0.05 |
| Timestamp | RAND_001 | 5/9 | 4/2 | 0.36 / 0.67 |
| Timestamp | TIME_012 | 0/34 | 0/29 | 0.00 / 0.00 |
| Timestamp | TIME_011 | 0/2 | 0/3 | 0.00 / 0.00 |
| Timestamp | TIME_004 | 0/2 | 0/0 | 0.00 / - |
| Timestamp | TIME_007 | 0/3 | 0/3 | 0.00 / 0.00 |
| UnusedReturn | EXC_007 | 74/35 | 45/18 | 0.68 / 0.71 |
| UnusedReturn | RET_001 | 18/116 | 18/81 | 0.13 / 0.18 |
| UnusedReturn | RET_002 | 12/172 | 11/151 | 0.07 / 0.07 |
| UnusedReturn | EXC_006 | 0/4 | 2/8 | 0.00 / 0.20 |
| UnusedReturn | EXC_005 | 0/7 | 0/7 | 0.00 / 0.00 |
| UnusedReturn | EXC_002 | 0/6 | 0/9 | 0.00 / 0.00 |
| UnusedReturn | EXC_001 | 0/4 | 0/4 | 0.00 / 0.00 |

## 2. Slither 0.11.6 detectors (mapped ones; ran on 1,132/3,901 files that compile)

| class | rule | dev TP/FP | hold TP/FP | precision dev / hold |
|---|---|---|---|---|
| AccessControl | SL:tx-origin | 2/2 | 4/0 | 0.50 / 1.00 |
| AccessControl | SL:arbitrary-send-eth | 2/4 | 1/3 | 0.33 / 0.25 |
| AccessControl | SL:arbitrary-send-erc20 | 1/3 | 0/6 | 0.25 / 0.00 |
| AccessControl | SL:suicidal | 1/1 | 0/0 | 0.50 / - |
| AccessControl | SL:arbitrary-send-erc20-permit | 0/0 | 1/0 | - / 1.00 |
| CallToUnknown | SL:controlled-delegatecall | 4/0 | 1/2 | 1.00 / 0.33 |
| DoS | SL:calls-loop | 12/41 | 10/36 | 0.23 / 0.22 |
| DoS | SL:incorrect-equality | 2/26 | 1/29 | 0.07 / 0.03 |
| DoS | SL:msg-value-loop | 1/0 | 2/0 | 1.00 / 1.00 |
| DoS | SL:return-bomb | 1/0 | 0/0 | 1.00 / - |
| DoS | SL:locked-ether | 0/1 | 0/0 | 0.00 / - |
| DoSGas | SL:costly-loop | 2/13 | 1/8 | 0.13 / 0.11 |
| Reentrancy | SL:reentrancy-events | 11/94 | 10/72 | 0.10 / 0.12 |
| Reentrancy | SL:reentrancy-eth | 7/14 | 7/7 | 0.33 / 0.50 |
| Reentrancy | SL:reentrancy-no-eth | 2/48 | 4/30 | 0.04 / 0.12 |
| Reentrancy | SL:reentrancy-benign | 3/46 | 2/47 | 0.06 / 0.04 |
| Reentrancy | SL:reentrancy-unlimited-gas | 0/7 | 3/3 | 0.00 / 0.50 |
| Reentrancy | SL:reentrancy-balance | 1/7 | 0/3 | 0.12 / 0.00 |
| TOD | SL:out-of-order-retryable | 0/1 | 0/0 | 0.00 / - |
| Timestamp | SL:timestamp | 76/198 | 47/127 | 0.28 / 0.27 |
| Timestamp | SL:weak-prng | 11/7 | 11/3 | 0.61 / 0.79 |
| UnusedReturn | SL:unchecked-send | 17/4 | 11/7 | 0.81 / 0.61 |
| UnusedReturn | SL:unchecked-transfer | 6/17 | 6/19 | 0.26 / 0.24 |
| UnusedReturn | SL:unused-return | 5/37 | 0/38 | 0.12 / 0.00 |
| UnusedReturn | SL:unchecked-lowlevel | 1/1 | 2/0 | 0.50 / 1.00 |

## 3. Semgrep Decurity security rules (42) that fired

| class | rule | dev TP/FP | hold TP/FP | precision dev / hold |
|---|---|---|---|---|
| AccessControl | SG:bad-transferfrom-access-control | 0/1 | 1/0 | 0.00 / 1.00 |
| CallToUnknown | SG:delegatecall-to-arbitrary-address | 2/0 | 0/0 | 1.00 / - |
| DoS | SG:incorrect-use-of-blockhash | 0/0 | 0/1 | - / 0.00 |
| IntegerOU | SG:basic-arithmetic-underflow | 18/296 | 6/258 | 0.06 / 0.02 |
| Reentrancy | SG:curve-readonly-reentrancy | 0/0 | 1/0 | - / 1.00 |
| Reentrancy | SG:balancer-readonly-reentrancy-getpooltokens | 0/10 | 0/1 | 0.00 / 0.00 |
| Reentrancy | SG:uniswap-callback-not-protected | 0/1 | 0/4 | 0.00 / 0.00 |
| Reentrancy | SG:balancer-readonly-reentrancy-getrate | 0/1 | 0/1 | 0.00 / 0.00 |
| TOD | SG:no-slippage-check | 3/2 | 0/0 | 0.60 / - |
| UnusedReturn | SG:arbitrary-low-level-call | 0/9 | 0/11 | 0.00 / 0.00 |

## 4. Full external rule inventory (499 rules; names per tool in external_benchmarks/rule_sources/RULE_INVENTORY.tsv)

- 4naly3er: 169 rules
- slither: 101 rules
- aderyn: 90 rules
- securify2: 81 rules
- semgrep: 57 rules
- wake: 1 rules

## 5. CVEs in the training data (94 distinct)

- **IntegerOU** (82): CVE-2018-10299, CVE-2018-10376, CVE-2018-10468, CVE-2018-10706, CVE-2018-10973, CVE-2018-11239, CVE-2018-11335, CVE-2018-11411, CVE-2018-11429, CVE-2018-11446, CVE-2018-11561, CVE-2018-11687, CVE-2018-12025, CVE-2018-12062, CVE-2018-12063, CVE-2018-12070, CVE-2018-12511, CVE-2018-13041, CVE-2018-13068, CVE-2018-13069, CVE-2018-13070, CVE-2018-13072, CVE-2018-13078, CVE-2018-13085, CVE-2018-13130, CVE-2018-13146, CVE-2018-13167, CVE-2018-13169, CVE-2018-13177, CVE-2018-13183, CVE-2018-13189, CVE-2018-13198, CVE-2018-13200, CVE-2018-13201, CVE-2018-13205, CVE-2018-13211, CVE-2018-13214, CVE-2018-13219, CVE-2018-13221, CVE-2018-13223, CVE-2018-13225, CVE-2018-13325, CVE-2018-13328, CVE-2018-13472, CVE-2018-13473, CVE-2018-13493, CVE-2018-13494, CVE-2018-13530, CVE-2018-13533, CVE-2018-13536, CVE-2018-13540, CVE-2018-13548, CVE-2018-13555, CVE-2018-13585, CVE-2018-13588, CVE-2018-13592, CVE-2018-13594, CVE-2018-13605, CVE-2018-13613, CVE-2018-13644, CVE-2018-13645, CVE-2018-13663, CVE-2018-13666, CVE-2018-13690, CVE-2018-13698, CVE-2018-13722, CVE-2018-13729, CVE-2018-13836, CVE-2018-14001, CVE-2018-14003, CVE-2018-14004, CVE-2018-14006, CVE-2018-14063, CVE-2018-14087, CVE-2018-14088, CVE-2018-14576, CVE-2018-17882, CVE-2018-18665, CVE-2020-17752, CVE-2020-24837, CVE-2021-33403, CVE-2021-34270
- **Timestamp** (7): CVE-2018-12056, CVE-2018-12454, CVE-2018-12885, CVE-2018-12975, CVE-2018-14715, CVE-2018-17877, CVE-2018-17987
- **AccessControl** (2): CVE-2020-17753, CVE-2023-47034
- **CallToUnknown** (1): CVE-2018-14085
- **DoS** (1): CVE-2018-13877
- **Reentrancy** (1): CVE-2023-47033

## 6. Real attacks in the training data: DeFiHackLabs (pre-2025, 91 incidents)

- **OtherLogic** (71): AIS 2023-11, APEMAGA 2024-06, ApeDAO 2023-07, Astrid 2023-10, AzukiDAO 2023-07, BEGO 2022-10, BEVO 2023-01, BNO 2023-07, BXH 2022-09, Bao 2023-07, Bitpaidio 2023-05, BonqDAO 2023-02, BurnsDefi 2024-02, Burntbubba 2023-11, Carrot 2022-10, CitadelFinance 2024-01, CompounderFinance 2023-06, Conic02 2023-07, DDCoin 2023-06, DePayRouter 2023-10, DualPools 2024-02, EFLeverVault 2022-10, EHIVE 2023-08, ERC20TokenBank 2023-05, FAPEN 2023-05, FIL314 2024-04, GYMNET 2023-07, HYPR 2023-12, HedgeyFinance 2024-04, Hopelend 2023-10, Juice 2024-03, Kub_Split 2023-09, LUSD 2023-07, MAMO 2023-12, MIC 2024-01, MIMSpell2 2024-01, MidasCapitalXYZ 2023-06, Miner 2024-02, Moonhacker 2024-12, MyAi 2023-06, NewFi 2023-07, OpenLeverage 2023-10, OpenLeverage2 2024-04, OrbitChain 2024-01, Palmswap 2023-07, PineProtocol 2023-12, RES 2022-10, Raft 2023-11, RedKeysCoin 2024-05, SELLC 2023-05, SELLC02 2023-05, SELLC03 2023-06, SUT 2023-07, ShibaToken 2023-11, Spartan 2021-05, SwampFinance 2023-11, SwarmMarkets 2024-02, TCH 2024-05, UwuLend_First 2024-06, WECO 2023-11, WiseLending 2023-10, WiseLending02 2024-01, XAI 2023-11, Yearn_ydai 2021-02, Yield 2024-04, ZS 2023-10, ZongZi 2024-03, Zunami 2023-08, bZx 2023-12, bzx 2020-09, kTAF 2023-10
- **Reentrancy** (12): BarleyFinance 2024-01, CAROLProtocol 2023-11, Conic 2023-07, Game 2024-02, JAY 2022-12, Libertify 2023-07, NBLGAME 2024-01, NFTTrader 2023-12, SpankChain 2018-10, Sturdy 2023-06, XSDWETHpool 2023-09, uniclyNFT 2023-09
- **AccessControl** (6): BabySwap 2022-10, Leetswap 2023-08, Paraswap 2024-03, Templedao 2022-10, Uerii 2022-10, XaveFinance 2022-10
- **CallToUnknown** (2): ChaingeFinance 2024-04, MIMSpell 2023-06

## 7. Rules from major papers (conditions in RESEARCH_tools_2026-12-08.md; implemented ones marked ✔)
| paper (venue) | class | rule idea | used |
|---|---|---|---|
| Sailfish (S&P'22) | Reentrancy, TOD | hazardous access: two public functions touch the same storage, one writes (stale read / destructive write) | partly (R2 cross-function, TOD pairs = next) |
| AChecker (ICSE'23) | AccessControl | access-control variables mined from msg.sender comparisons; unguarded writers | ✔ ACC_V10_ACVAR |
| Ethainter (PLDI'20) | AccessControl | composite tainting: guard whose variable is itself unguarded-writable; non-sanitising guards | partly |
| SPCon (ISSTA'22) | AccessControl | access policies mined from transaction history | no (needs chain history) |
| OSPREY (USENIX Sec'25) | AccessControl | approved-controllable transferFrom with caller-chosen `from` | ✔ ACC_V10_FROM |
| MadMax (OOPSLA'18), eTainter (ISSTA'22) | DoS/Gas | unbounded loops over attacker-growable storage; eTainter exclusions (owner-only, gasleft, fixed size, caps) | ✔ in dos_v2 D1/D2 + exclusions next |
| Clairvoyance (ASE'20), ReEP | Reentrancy | path-protective techniques / FP filters: trusted target, view callee, sender checks | ✔ trusted-target filter |
| AutoAR (NDSS'25) | Reentrancy | 12 anti-reentrancy patterns (locks, sender checks, CEI) to cut FPs | partly (lock by body) |
| SliSE (FSE'24) | Reentrancy | program-slicing + symbolic check of reentrancy warnings | no |
| Securify2 (ETH Zurich) | TOD, AC, Reentrancy | TODAmount / TODReceiver / TODTransfer, UnrestrictedWrite, no-write-after-call | partly |
| AME/CGE (IJCAI'21, TKDE) / Messi-Q | Reentrancy, Timestamp, IntegerOU | expert patterns (callValueInvocation, balanceDeduction, timestamp contaminate) | ideas only (their labels = their patterns) |
| Nyx (2024-25), front-running studies | TOD | function-pair front-running condition; on-chain bounds | next |
| VOLCANO (SmartScan) | all | clone signatures of 215 seeds (NiCad) | not used (source of BCCC label noise) |
| Chaliasos (ICSE'24), Zhang (ICSE'23), Durieux (ICSE'20) | all | evaluations: tools prevent 8% of real attacks; >80% of exploitable bugs out of reach; 9 tools find 42% | context for limits |
