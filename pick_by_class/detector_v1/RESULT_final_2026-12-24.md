# Result of the one-time measurement of detector v1 (2026-12-24)

**Claim A (pooled, at least 98 %): FAIL.** 496 of the first 500 alert clusters were confirmed (99.2 %). The registered rule allows 3 unconfirmed; the fourth came at alert 332. Claim B was not tested, because A did not pass.
Verdicts are AI grading (Claude Opus 5.6 and Claude Sonnet 5.6, blind, right only if both say VULN). Protocol: `PREREG_final.md`, in force at bedb4e0, before any reserved contract was opened. Row by row: `RESULT_final_2026-12-24.jsonl`.

| look | not confirmed | allowed | outcome |
|---|---|---|---|
| 200 | 2 | 0 | go on |
| 313 | 3 | 1 | go on |
| 500 | 4 | 3 | fail |

The exact one-sided 95 % bound of 496 / 500, taken alone, is 98.18 %. **It is not a pass:** three looks were registered, with 3 as the limit, and the rule does not change after the count. It says only that v1 is probably close to or above 98 %, not that this was shown.

| class | units | share | not confirmed | right | lower bound |
|---|---|---|---|---|---|
| UnusedReturn | 439 | 87.8 % | 2 | 99.5 % | 98.6 % |
| TOD (all of it slippage) | 44 | 8.8 % | 2 | 95.5 % | 86.4 % |
| Timestamp | 11 | 2.2 % | 0 | 11 / 11 | 76.2 % |
| AccessControl | 6 | 1.2 % | 0 | 6 / 6 | 60.7 % |
| CallToUnknown | 0 | 0 % | | none seen | |
| **without UnusedReturn (not a test of B)** | 61 | 12.2 % | 2 | 96.7 % | 90.0 % |

| shape | units | not confirmed |
|---|---|---|
| dropped bool of ERC20 `transfer` / `transferFrom` | 415 | 2 |
| dropped result of `.call` / `.send` (U1) | 24 | 0 |
| swap with minimum 0, by anybody (`TOD_V15_SWAP_ZERO`) | 27 | 0 |
| swap with minimum 0, by a role (`TOD_V15_SWAP_ROLE`) | 17 | 2 |
| block time decides a payout | 11 | 0 |
| open setter | 6 | 0 |

## The four not confirmed
| alert | shape | why |
|---|---|---|
| 74, `ShibaBurn.withdrawToken` | ERC20 bare | the token is the contract itself; its `transfer` reverts or returns true. Opus SAFE, Sonnet VULN |
| 274, `NAUGHTYCAT.withdrawToken` | ERC20 bare | the same. Opus SAFE, Sonnet VULN |
| 117, `DividendDistributor.deposit` | swap by a role | the path goes from WBNB to WBNB, so there is no market to manipulate. Both SAFE |
| 332, `LastKazakhstanDegen.transfer` | swap by a role | the swap is reached only when a tax-exempt address sends to itself. Opus SAFE, Sonnet VULN |

Three of the four can be told by a mechanical check (token is `address(this)`; first and last token of the path are equal). Claude's reading, after grading ended.

## Validity
- Decoys over the three kits: wrongly VULN on SAFE: Opus 0 / 183, Sonnet 3 / 183; both together 0 / 183. Missed VULN: 0 / 90 for both. Every kit was valid by itself.
- All three SAFE decoys that Sonnet called VULN are UnusedReturn functions with an unchecked call in a helper. The decoy truth looks at the function itself; counted as grader mistakes.
- Graders agree on 497 of 500.

## Contracts
- Files 1 to 5,000 of the registered order scanned: 4,908 compiled, 8 left out because their text equals a held incident or development file. They gave 939 units after leaving out 83 clusters met in development. The first 500 units lie in the first 2,382 files.
- Files 5,001 to 10,000 were fetched and 190 of them scanned when A failed. They count as used. **A later version starts at file 10,001**; 81,097 registered files are left.

## Departures from the protocol
- Grading ran while the scan was still going. The first units do not depend on later files, and the checksum of the first 200 stayed the same. The scan was stopped when A failed, not at 500 units for B.
- The look 201 to 313 was sent out and hit the account's usage limit before any verdict was written, except one batch of 4 items that was complete and kept. The other nine batches were sent again unchanged. No safeguard refusal occurred and no verdict was asked for twice.
- The scan was interrupted for about two and a half hours and resumed from its output.

## Attempts
Versions measured by this protocol so far: 1. Passed: 0.
