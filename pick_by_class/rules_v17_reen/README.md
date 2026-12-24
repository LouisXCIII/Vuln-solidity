# rules_v17_reen: reentrancy shapes from real attacks (2026-12-23)

Research rule by Claude, off by default (`RULES_V17_REEN=1` turns it on), not wired into the analyzer. It reads the events of `../rules_v14/time_reen_typed.py`, which stays frozen at the version
measured in round 4. **Development numbers only: a blind measurement was tried and found too few contracts, so there is no precision figure to quote.**

## The 12 incidents that rules_v14 misses (of the 18 reentrancy incidents in the development part of PR 22)

| group | incidents | what is done |
|---|---|---|
| the NFT leaves before the stake is cleared | NBL | `REEN_V17_NFT_OUT` |
| a lending market pays ETH before it writes the position that its comptroller reads | Paribus | `REEN_V17_MARKET` |
| ETH leaves while a slot in another function's price is old | Sumer, MRP | `REEN_V17_PRICE` |
| own balance measured around a call that the caller steers | RuggedArt | `REEN_V17_ROUTER` |
| the checked party of a deal can be changed inside the hook | NFTTrader | `REEN_V17_PARTY` |
| hook of an ERC777 token chosen by the admin: SAFE under definition A23 | Lendf.Me, Bistroo, N00d | outside the definition; only louis can change that |
| the hook or the missing write is in another contract | Revest, EarningFarm, Rari | cannot be decided from this source alone |

The rule alerts on all six of the first five groups. That is not recall: it was written from these six. With rules_v14 the count on the 18 incidents goes from 6 to 12. Held incidents were not opened or run.

## On other development contracts
Text prefilter `measure/cand17.py` on 506,179 files already used for development (Ethereum 00 to fb, Polygon 00 to af, BSC 00 to 2f; addresses of held incidents skipped): 11,162 candidate files, 10,523 compiled.

- First run: 63 alerts, all read by Claude. About 14 were wrong or doubtful; the causes were corrected (a purchase that is paid each time, a slot already written before the hook, a checked subtraction or a new check
  after it, a balance compared again, a branch the call site rules out).
- Now: 47 alerts in 42 files (`DEV_ALERTS_2026-12-23.jsonl`). By the same reading 44 look right, including the BatchSwap incident itself. 3 are doubtful: THICC_STAKING (the outer call seems to revert) and the two `PRICE` alerts.
  One reader, not blind, on the data the corrections were made from: **do not quote 44 of 47 as precision.** Only one of the 47 (wUSDR `runStrategy`) is also found by rules_v14.
- The corrections also silence three alerts that looked right: MiningCenterETH `groupStakingUnStaking`, TIGStaking `unStakeNFT`, and Page `release` (rules_v14 still reports that one).
- `NFT_OUT` gives 43 of the 47. In 23 of them the contract holds ERC1155 items of many users and the same items can leave twice; in 20 the reward or deposit that goes with an NFT is paid twice, which needs the
  attacker to send the NFT back during the hook.
- `MARKET`, `ROUTER`, `PARTY` and `PRICE` are rare: outside the incidents they gave 0, 1, 0 and 2 alerts. `PRICE` has no convincing alert outside its two incidents.

## Blind measurement, 2026-12-23: stopped for want of data, no precision figure
Rule and protocol were frozen first (`PREREG_round5.md`, a59b008; addendum 539b3fa, written when only counts were known).

| collection | files | candidates | compiled | NFT_OUT alerts | other alerts | new clusters, running total |
|---|---|---|---|---|---|---|
| BSC 30 to ef | 273,092 | 3,771 | 3,597 | 14 | 1 | 5 |
| Polygon b0 to ef | 35,945 (7,953 left out, read by PR 28) | 907 | 841 | 4 | 1 | 6 |
| Arbitrum 00 to ef | 57,236 | 1,581 | 1,452 | 4 | 1 | 8 |
| Avalanche 00 to ef | 34,416 | 839 | 768 | 3 | 1 | 10 |
| Fantom 00 to ef | 35,205 | 685 | 637 | 1 | 0 | 10 |
| Optimism 00 to ef | 12,035 | 356 | 328 | 0 | 0 | 10 |

- 447,929 files (85 of held incidents skipped unread) gave 30 alerts, but only **10 new clusters**, all `NFT_OUT`. The protocol asks for 29 to pass and 15 to grade at all, so **nothing was graded** and nobody has read these 10.
  They are in the project files, `rules_v17_reen/round5_unread/`.
- The other four alerts belong to functions already seen in development; the four rare shapes have no new cluster at all.
- About one new cluster per 45,000 files. What is still unopened in these collections (f0 to ff, Ethereum fc to ff) would add one or two. 29 clusters need another source, such as contracts verified after 2024.

## Status
Keep the rule off. It explains six real incidents and points at contracts worth reading; its precision is unknown.

## Run
```
SOLC_DIR=DIR python3 test_reen_attacks.py      # solc-v0.8.19; 28 functions
RULES_V17_REEN=1 SOLC_DIR=DIR python3 -c "import reen_attacks as R; print(R.detect({'a.sol': open('FILE.sol').read()}))"
```
