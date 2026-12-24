# dosgas_growth_v1: how many strangers does it take to block a function?

Runs a contract with real transactions, adds strangers one by one, and records the gas a function needs against their number. It then asks
at which number the function passes a gas limit, and calls it with exactly that much gas to see whether it fails. **No label is changed and
nothing is approved for training.** The DoSGas definition (G1) is still a draft.

What counts as the defect: strangers can make the loop grow without bound. The crossing point only says how strong the evidence is, so a
row is not dropped because its crossing is far away.

## Result on the 269 DoSGas rows of both packages (`RESULT_dosgas_2026-12-24.jsonl`)

| | Rows | Gas rises for a fixed call (`GROWS`) | Contracts or clone families |
| --- | --- | --- | --- |
| Vulnerable, `rare_class_v1` | 98 | 97 | |
| Vulnerable, `package_rounds_01_02` | 28 | 17 | |
| Vulnerable, together | 126 | 114 | 77 of 87 |
| Safe, together (61 of them never graded) | 143 | 0 | |

- Rows of `rare_class_v1` were picked by an earlier version of the same experiment, so 97 of 98 is a repeat, not independent proof. The 28 other
  rows came from another engine; the 11 not repeated here need a call sequence this runner did not find. None of them is a refutation.
- For 81 of the 114, the call was seen to fail when it got exactly the limit of its own time. For the others the crossing is a straight-line extrapolation.
- Strangers needed (median, smallest, largest): limit of the contract's time 2,940 / 141 / 28,946 for `rare_class_v1` and 1,386 / 67 / 8,256 for the factory rows.
- `keep` rows only, grouping near copies (4-token Jaccard >= 0.8) and functions of one contract: 87 vulnerable families from 126 rows, 64 safe from 82.
  Grouping functions only: 126 and 82, since both packages had already removed near copies. No near copy is shared between the packages.
  With the looser mark 0.6 it is 83 and 62.

## Which gas limit

| Ethereum, from | Block limit | | BSC, from | Block limit |
| --- | --- | --- | --- | --- |
| 2016 | 4.7M | | launch | 60M used (node setting before BEP-91) |
| mid 2017 | 6.7M | | second half of 2021 | 75M (BEP-91) |
| December 2017 | 8M | | July 2024 | 140M |
| September 2019 | 10M | | September 2026 | 70M target |
| mid 2020 | 12.5M | | | |
| April 2021 | 15M | | | |
| August 2021 (London) | 30M | | | |
| 2025 | 36M, 45M, 60M | | | |

**Today neither 30M nor 60M is the limit that matters.** One transaction may ask for at most 16,777,216 gas on Ethereum (EIP-7825, Fusaka,
December 2025) and on BSC (BEP-652). The runner reports `era_limit`, `tx_cap`, `old_30M` and `block_now`.

Sources: [stake.fish, sampled blocks 2021 to 2026](https://blog.stake.fish/ethereum-gas-limit-history/), [Gate, 2015 to 2021](https://www.gate.com/learn/articles/ethereum-gas-limit-analysis/4461),
[EIP-7825](https://github.com/ethereum/EIPs/blob/master/EIPS/eip-7825.md), [BEP-91](https://github.com/bnb-chain/BEPs/blob/master/BEPs/BEP91.md), [BEP index](https://github.com/bnb-chain/BEPs),
[BNB Chain, 140M](https://x.com/BNBCHAIN/status/1807791637550243850), [Cryptonomist, 70M](https://en.cryptonomist.ch/2026/09/14/bnb-smart-chain-upgrade/).
The limits before 2021 are known by month only, so the block numbers in `ETH` and the dates of the first two BSC lines are approximate. Deployment blocks come from Sourcify (known for 113 of the 114).

## Correction to `rare_class_v1`

The first experiment used `pyrevm`, which ignores the chosen fork and keeps storage "warm" between calls. It therefore counted too little
gas per list entry: in the eight functions compared, the crossing came out 1 to 20 times too far away, mostly about 4 times. The labels stand, because the error only made blocking look harder, but its
`n_block` and `reach` values in `evidence` are too high. Use the numbers here. `evmd` sends real transactions, so storage starts cold and each fork has its own prices.

## Use on other clusters

    cd evmd && cargo build --release && cd ..
    SOLC_DIR=./solc python3 test_gasgrow.py                      # 11 cases with a known answer, and the local file format
    SOLC_DIR=./solc python3 gasgrow.py IN.jsonl OUT.jsonl 8 0 4  # and 1 4, 2 4, 3 4 at the same time
    python3 sumup.py IN.jsonl OUT.jsonl

Needs `eth_abi` and `pyrevm` (imported by the shared helpers) and one solc binary per version, named `0.4.26` and so on. `IN.jsonl`: one row per
function with `id`, `chain`, `function`, `pragma`, `source` (the **whole** contract file) and, if known, `contract`, `address`, `deploy_block`.

The local export `dosgas_100_nguon.jsonl.gz` is read as it is (`cluster_id`, `fn`, null `chain` and `address`). Without an address the time of the contract
comes only from its pragma, so `era_from` says so and the limit is the one of the earliest possible date: the real contract may be younger and its limit
higher. A missing chain is treated as Ethereum (`chain_known` false). The limits of today do not depend on either.

Every row gets a status. `NOCOMPILE` lists each compiler tried and its error; it tries up to six versions the pragma allows, first as written and then with
bases put in order. A bare function gives `NOSOURCE`. `FLAT`, `NOGROW` and `NOCALL` mean "not shown", never "safe".
`GROWS_ARG` (the caller passes the growing number) and `PAGED` (stops on low gas and resumes) are not DoSGas under the draft.

## Limits

- Outside contracts are stand-ins that answer 1, so a contract that needs a real price feed or token may not run.
- When the growth is quadratic the straight line gives too large a number of strangers.
- `files`: `gasgrow.py` runner, `evmd/` the EVM, `evm_mine.py`, `fn.py`, `flat.py` helpers, `families.py` the clone count, with paths of the cloud machine.
