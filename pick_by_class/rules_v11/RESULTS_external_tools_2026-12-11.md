# The vendor rule sets, run - not just read

Ngày 2026-12-11. METHOD_CHARTER bước 4 và quy tắc 8. Cho tới hôm nay các công cụ của các hãng đã được
**đọc mã nguồn** (RESEARCH_tool_sources_2026-12-08) và mượn từ vựng, nhưng **chưa công cụ nào được cài
hay chạy** để đo như một hàm gán nhãn. Đây là lần đầu.

## 0. Cái gì chạy được, trên corpus nào - và vì sao không

```
tool          vendor / paper            licence    status        corpora it can analyse
Slither 0.11.6  Trail of Bits            AGPL-3.0   RUN           SmartBugs 139/143, Salzano 2178/2182, DAppSCAN 587/948
Aderyn 0.6.8    Cyfrin                   GPL-3.0    RUN           SmartBugs 125/143, Salzano 1420/2182
Mythril 0.24.8  ConsenSys                MIT        RUNNING       SmartBugs, and a seeded uniform sample of 150 Salzano files
                                                                   (symbolic: ~1.5 min per file per worker)
Securify2       ETH Zurich (CCS 2018)    Apache-2.0 RUN           DAppSCAN files admitting solc 0.5.12: 19 of 85 compile
Wake 4.22.1     Ackee                    ISC        INSTALLED     solc >= 0.6.2 only - none of SmartBugs / Salzano
4naly3er        Code4rena bot            GPL-3.0    FAILS         bundled solc 0.8.23 only; crashes on 0.4 in its NC detectors
semgrep-rules   Trail of Bits            AGPL-3.0   N/A           the repo has no Solidity rules
```

Licences: the AGPL/GPL tools are RUN as external processes and their findings used as measurement
data; no line of their code is copied into this project. `ext_tools/*.py` call the binaries.

**DAppSCAN compiles for only 62% of files, for a reason in the dataset itself**: it ships a subset of
each audited project, and imported local files are often missing (`Endpoint.sol` imports
`./interfaces/ILayerZeroReceiver.sol`, which DAppSCAN does not contain). No compiler-based tool can
analyse those files; the project's own pipeline handles them in parse-only mode. Two defects of mine
on the way there were fixed: the pipeline's `solc` field is the parse fallback (0.8.19), not the
file's version - the compiler is now chosen from the PRAGMA (highest installed solc that satisfies
it) - and the 449 files importing a package now resolve against era-matched OpenZeppelin / Uniswap
releases. Success went 29% -> 62%; the rest is missing local files. Every comparison below uses only
functions in files EVERY compared tool analysed.

## 1. What the literature already said, and it held

Oss & Budde (60 human-labelled contracts, `rules_v10/RESEARCH_tools_part2`): Slither / Mythril / Remix
reach precision .19/.22/.19 on unchecked-return and .05/.07/.03 on reentrancy - 92% of their flags
false. So running the vendor tools does not by itself fix precision. What can is **agreement between
independent analysers**, which is the hypothesis measured here.

## 2. Results, rules vs Slither, on all three benchmarks

```
class         corpus     rules (P, R)     Slither (P, R)    BOTH fire (P, R)
Reentrancy    DAppSCAN   0.075  0.60      0.083  0.47       0.107  0.38
              Salzano    0.037  0.81      0.041  0.48       0.068  0.47
              SmartBugs  0.206  0.97      0.630  1.00       0.700  0.97
UnusedReturn  DAppSCAN   0.072  0.74      0.103  0.86       0.122  0.70
              Salzano    0.267  0.93      0.242  0.89       0.298  0.89
              SmartBugs  0.786  1.00      0.816  0.94       0.827  0.94
Timestamp     DAppSCAN   0.039  0.82      0.026  0.56       0.036  0.50     not consistent
              Salzano    0.401  0.96      0.436  0.88       0.518  0.88
              SmartBugs  0.205  0.88      0.101  0.41       0.156  0.41
AccessControl Salzano    0.031  0.72      0.040  0.11       0.090  0.10     recall collapses
DoS / DoSGas / CallToUnknown: Slither adds nothing usable.  IntegerOU / TOD: Slither has no detector.
```

**Agreement raises precision for Reentrancy and UnusedReturn on all three benchmarks.** For Timestamp
it helps on Salzano and hurts on the other two, so it is not used.

### The strongest single lever: Slither's own High-impact reentrancy check

```
Reentrancy                   DAppSCAN          Salzano           SmartBugs
rules                        P 0.075 R 0.60    P 0.037 R 0.81    P 0.206 R 0.97
reentrancy-eth alone         P 0.118 R 0.11    P 0.276 R 0.44    P 0.800 R 0.97
rules AND reentrancy-eth     P 0.162 R 0.07    P 0.298 R 0.44    P 0.800 R 0.97
```

Precision 2.2x / 8x / 3.9x, on every benchmark. Recall collapses on DAppSCAN because modern DeFi
re-entry is mostly token- or callback-based and `reentrancy-eth` is about ether. So it is a
CONFIDENCE TIER, not a filter.

### A mapping error of mine, corrected by the tool's own definitions

My first mapping sent `reentrancy-benign`, `reentrancy-events` and `reentrancy-unlimited-gas` to
Reentrancy. Slither documents them as re-entry that cannot corrupt state, re-entry that only reorders
events, and an informational note about send/transfer. Mapped wrongly they measured P 0.006 / 0.019 /
0.008 on Salzano and dragged the whole family down. Fixed by the definitions, not by those numbers,
and re-attached from the raw output.

## 3. Aderyn adds little on these corpora

On SmartBugs, the three-way vote for Reentrancy is P 0.459 (all three) / 0.310 (>= 2 of 3) at R 0.74 /
0.96, against 0.177 for the rules. On Salzano it fails on 35% of files and its detectors target modern
0.8 code: Reentrancy >= 2 of 3 is P 0.044 against 0.042, and its `unsafe-erc20-operation` is noise for
UnusedReturn (P 0.033). It is a 0.8-era tool and these are mostly 0.4-era corpora.

## 4. Correcting what I said yesterday

I wrote that the next step needed a person to label a mechanism-faithful set. That skipped the
charter's own route: rule 8 says take the vocabulary of the reputable tools, and their AGREEMENT is
independent evidence that needs no person. A labelled set is still the only way to put a precision
number on DAppSCAN that means "mechanism" - but it is not the next step, and the tools were.

## 5. Mythril - interim, and the one result that needs a second benchmark

On the first 60 SmartBugs files Mythril finished (352 functions where it, Slither and the rules all
ran), the class Slither cannot touch moved most:

```
IntegerOU   rules P 0.339 R 1.00   Mythril P 0.484 R 0.75   >= 2 agree P 0.833 R 0.75   (18 labels)
Reentrancy  rules P 0.364 R 1.00   Mythril P 0.500 R 0.50   >= 2 agree P 0.800 R 1.00   (10 labels)
```

Symbolic SWC-101 agreeing with the project's IntegerOU rules took precision 0.339 -> 0.833. That is one
benchmark and 18 labels, which METHOD_CHARTER rule 1 does not accept as a conclusion, so Mythril is
running on a seeded uniform sample of 150 Salzano files (3611 functions, 81 IntegerOU positives) - not
a sample of positive files, which would bias precision. Its verdict is the open item.

## 6. Securify2 - coverage only

19 DAppSCAN files, 607 functions, one or two positives per class: no number here can support a
conclusion, and none is drawn. On reading, its first violation was "Unused Return" on
`token.allowance(address(this), spender).add(value)`, whose return value is used - the 92%-false
reading of the tool literature again. Built from a copy whose Dockerfile only adds this session's
egress CAs and pins graphviz for Python 3.7.
