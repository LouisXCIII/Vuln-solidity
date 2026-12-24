# Round 4 on unopened contracts: fixed before the data is read (2026-12-22)

Rule: `time_reen_typed.py`, sha256 `2ba15c2ae50b7d33...`, as committed together with this file. It is not changed until every number below is written down.

## What changed since round 3 (each with a test in `test_time_reen_typed.py`)
1. The re-entered ERC721 mint would ask for the id that exists by now (id from the same block hash, or from a slot not changed yet).
2. The stock of the item is counted down under checked arithmetic after the hook.
3. A switch is turned off when the supply is used up, and the supply is raised before the hook.
4. A role of the caller that sits in a slot looked up by the caller, or is called level or rank.
5. A target taken from a deal that can only be opened with a listed contract.
6. Hashing a draw again gives an id, not a draw.

Round 3 re-read with this rule (development data now, so not a result): 0 of 248 confirmed alerts lost, 10 of 16 unconfirmed ones silent, 0 new alerts. On the older
development data 3 of 1,428 alerts are gone, 0 new. Six unconfirmed alerts stay: c029, c052, c068, c150 (one-off code) and c220, c238 (the page did not show enough).

## Data
- Ethereum `tintinweb/smart-contract-sanctuary-ethereum` @ 015d010, mainnet f8 to fb. **fc to ff stay unopened.**
- Polygon @ 5e5bbae, mainnet 60 to af. **b0 to ff and testnet stay unopened.**
- BSC @ 74cf9ca, mainnet 20 to 2f. **30 to ff and testnet stay unopened.**
- Everything read before, round 3 included, is development data: a function seen in an alert there, or in a cluster with one, is left out.
- Contracts of held-back incidents are removed by address before anything is read (`measure/held.py`, 755 addresses).
- Seen before this file was committed: the number of files per folder (5,400 + 45,060 + 22,807), nothing else.
- Not D3, not a sealed or holdout set. Overlap cannot be checked here, so no row may be used for certification.

## Sample
As in round 3: text prefilters `cand.py` and `cand2.py`, one alert per cluster, random order, seed 20261228. At most Timestamp 100, Reentrancy main 150,
Reentrancy limit 40; the three groups are reported separately.

## Grading
As in round 3 (Opus and Sonnet, new session per batch, blind, right = both say VULN, UNSURE and disagreement count as wrong, same validity limits, the same 169 decoys), except:
- The page also shows up to five other public functions that write the slots of the alert. The decoys do not have these extra functions.
- Batches of 25 items instead of 35, so that a batch that is stopped costs less.
- A batch stopped by a safeguard is not run again and not graded by anyone else. Its alerts have one grader only; they are left out of the main number, and the
  number that counts them all as wrong is given next to it.
- Reported next to these numbers: the 41 alerts of round 3 that have one grader only (17 Timestamp, 15 main, 9 limit; counted as wrong: 129/150, 81/101, 38/50).
- "At least 98 %" is only said if the lower bound reaches 98 %. All results are "by AI grading". Recall is not measured.
