# Round 2 on unopened contracts: fixed before the data is read (2026-12-22)

Rule: `time_reen_typed.py`, sha256 `5a13e48e27a42c70...`, the version of commit f0e4aae. It is not changed until every number below is written down.

## Data
- Ethereum: `tintinweb/smart-contract-sanctuary-ethereum` @ 015d010, `contracts/mainnet` b0 to df. **e0 to ff stay unopened.**
- BSC: `tintinweb/smart-contract-sanctuary-bsc` @ 74cf9ca, `contracts/mainnet` 00 to 1f. **20 to ff and all of testnet stay unopened.** (They are about
  88 % of the BSC mainnet files.)
- Development data = Ethereum 00 to af. A function already seen there, or in a near-duplicate cluster with an alert there, is left out.
- Seen before this file was committed: only two counts for Ethereum b0 to df from the text prefilter (861 and 1,870 candidate functions).
  No contract, alert or name. Another thread read some of the Ethereum folders for a different rule (UnusedReturn); nothing of that was used.
- Not D3, not a sealed or holdout set. Overlap with them cannot be checked here, so no row of this round may be used for certification.

## Sample
One alert per cluster (4-gram Jaccard >= 0.5 on the function text), random order, seed 20261224, at most 200 for Timestamp and 175 for Reentrancy.

## Grading
- Every item of both classes shows the full function, every modifier, helper and library function it reaches, and the state it touches, from the
  start. Nothing is cut and **no item is graded a second time**. If something is missing, UNSURE counts as wrong.
- Two graders on different models (Opus, Sonnet), a new session per batch, blind to the rule, to each other and to the existence of decoys.
  Right = both say VULN. Everything else is wrong. No third opinion.
- 161 decoys (30 % or more), answer known without an AI grader's verdict:
  SAFE 103: real alerts with a lock added (25), real alerts with `_safeMint` replaced by `_mint` so that no external call is left (16, some next to
  their unchanged twin), four traced errors of the first round, no write after a call (10), time only compared with a stored date (40), timestamp hash
  only stored as an id (8). VULN 58: EVM-confirmed alerts (30), timestamp hash that decides a payment (28; compiler AST plus Claude's reading).
- The kit's rule stands: if a grader misses more than 10 % of the decoys on a side, or the bound on shared misses is above 10 %, the round is
  reported as **not valid**, whatever the alerts say. A decoy is only taken out if its recorded answer is shown wrong by a mechanical test.
- Reported per class: right / total, one-sided 95 % lower bound (Clopper-Pearson), every alert not confirmed. "At least 98 %" is only said if the
  lower bound reaches 98 % (149 with no miss, 236 with one). All results are "by AI grading".

## Is it more than a definition?
- With the verdict each grader also says what an outsider gets (`VALUE`, `SYBIL` = only passes a per-address limit that more addresses would pass
  too, `NONE`, `UNCLEAR`) and what has to be true of another contract. Reported: confirmed alerts where both say VALUE, where both say SYBIL, the rest.
- `measure/facts.py` lists from the AST which alerted functions call another contract at all, without asking anyone.
- The EVM check is run on every Reentrancy alert. It can only count against an alert; it is reported beside the result.

## Recall on known cases (no pass mark; any number is reported)
- Known attacks: DeFiHackLabs @ its current head, entries marked reentrancy or predictable randomness whose victim source is in the folders already opened
  or in this round's folders. Reported by kind, since cross-contract, read-only and ERC777 cases are outside the rule by design.
- InPlusLab ReentrancyStudy-Data `reentrant_contracts` (people verified them) and SmartBugs Curated `reentrancy`, `bad_randomness`, `time_manipulation`.
- The rule is not tuned on any of these.
