# rules_v17_reen: reentrancy shapes from real attacks (2026-12-23)

Research rule by Claude, off by default (`RULES_V17_REEN=1` turns it on), not wired into the analyzer. It reads the events of `../rules_v14/time_reen_typed.py`, which stays frozen at the version
measured in round 4. **Development numbers only: no blind measurement has been made, so there is no precision figure to quote.**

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

## Next
Freeze, then a blind measurement of `NFT_OUT` on contracts not yet read for Reentrancy (Ethereum fc to ff, Polygon b0 to ff, BSC 30 to ff;
8,000 files of Polygon b0 to ff were already used by PR 28 for other classes and should be listed or left out). `PRICE` should stay a warning until it has more evidence.

## Run
```
SOLC_DIR=DIR python3 test_reen_attacks.py      # solc-v0.8.19; 28 functions
RULES_V17_REEN=1 SOLC_DIR=DIR python3 -c "import reen_attacks as R; print(R.detect({'a.sol': open('FILE.sol').read()}))"
```
