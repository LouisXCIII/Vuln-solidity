# Result of the one-time measurement of detector v2 (2026-12-24, second measurement of the series)

**Claim A (pooled): PASS. Claim B (without UnusedReturn): PASS. Both are "98 % theo AI chấm".** Verdicts come from Claude Opus 5.6 and Claude Sonnet 5.6, blind, right only if both say VULN. No person has checked them.
Protocol: `PREREG_v2.md`, committed at 127d67b before any file after 10,000 was fetched. Row by row: `RESULT_v2.jsonl` (`a`, `b` = place in claim A and B).

| claim | look | not confirmed | allowed | outcome |
|---|---|---|---|---|
| A | 300 | 2 | 0 | go on |
| A | 500 | 3 | 3 | **pass** |
| B | 300 | 0 | 0 | **pass** |

| attempt | version | result |
|---|---|---|
| 1 | v1 | failed: 496 / 500 confirmed, 4 unconfirmed, 3 allowed |
| 2 | v2 | passed: A 497 / 500, B 300 / 300 |

A passed with nothing to spare: one more unconfirmed alert would have sent it to the look of 750.

## Per class
| class | in A: units, not confirmed | in B: units, not confirmed |
|---|---|---|
| UnusedReturn | 446, 3 | |
| TOD (all slippage, swap with minimum 0) | 28, 0 | 191, 0 |
| AccessControl (open setters) | 17, 0 | 74, 0 |
| Timestamp (block time decides a payout) | 9, 0 | 34, 0 |
| CallToUnknown | 0 | 1, 0 |

54 units count in both; 746 units were graded in all. Exact one-sided 95 % bounds, taken alone: TOD 191 / 191 98.4 %, AccessControl 74 / 74 96.0 %, Timestamp 34 / 34 91.6 %. **98 % is not shown for AccessControl, Timestamp or CallToUnknown by themselves.**
Silent: Reentrancy, IntegerOU, DoS, DoSGas, UncheckedCall as a class of its own, and the shapes listed in `shapes.py`, plus `TOD_V15_SWAP_ROLE`.

## What this rests on
- **T1.** All TOD alerts are slippage. If louis decides that slippage is not TOD, A keeps 472 units with 3 unconfirmed and B keeps 109. Neither then completes a look that passes, so both become "not shown".
- **AI graders.** Both could share a blind spot that the decoys do not show.
- **Verified BSC contracts** of the smart-contract-sanctuary collection. Not Ethereum, not newer code.
- **Precision only.** It says nothing about missed bugs. An alert says that the fault is there, not that money can be lost.

## The three not confirmed
| alert | shape | why |
|---|---|---|
| 139, `Masterchef.safeShirTransfer` | ERC20 bare | the token is a known contract in the same file whose `transfer` always returns true. Opus SAFE, Sonnet VULN |
| 194, `SHO._burn` | call bare | the balance before and after is compared, so the failure is noticed. Both SAFE |
| 313, `LPStakingV1.unstake` | ERC20 bare | the first line is `require(false)`, so the rest never runs. Both SAFE |

They are left in v2, which stays as frozen. The first and third could be told by a mechanical check in a later version.

## Validity
- A1: SAFE decoys wrongly VULN 0 / 88 for both graders, VULN decoys missed 0 / 41. A2: 1 / 61 for both (the same decoy) and 0 / 30. B1: 0 / 67 and 1 / 41 for both (the same decoy). Upper bounds of the shared miss rate: 3.3 %, 7.5 %, 4.4 %; the limit is 10 %.
- The SAFE decoy both called VULN is a swap where the caller gives the minimum but the deadline is `block.timestamp`; the definition names a missing deadline, so the decoy's truth is open to doubt. The VULN decoy both missed is a setter of a meaningless number in a contract called DummyContract. Both count as mistakes here.
- Graders agree on 499 of 500 in A and on all 246 new units in B.

## Contracts
Files 10,001 to 45,000 were fetched and count as used; 34,176 of them were scanned (33,476 compiled), 587 dropped as text already met. A's 500th unit lies in file 14,075, B's 300th in file 39,656. Files from 45,001 on (46,097) are still unopened.

## Departures from the protocol
- From file 15,001 the UnusedReturn part was not run (noted in the protocol before B was graded). On 116 files scanned both ways, with 157 alerts of the other classes, all alerts were the same.
- The scan stopped when both claims had passed, not at 750 units each.
- Kit B1 needed 106 decoys for its 30 % and had 104, so the first four of B3 were added. Kits A3, B2 and the rest of B3 were not used.
- The first sending of kit A1 hit the account's usage limit before any verdict was written; all 18 batches were sent again unchanged. The scan was interrupted for about three and a half hours.
- The protocol speaks of all alerts of files 1 to 10,000 as known. Only files 1 to 5,190 had been scanned, so it means the alerts of those.
