# TOD rules v15 (`RULES_V15_TOD`, off by default)

Seven narrow TOD shapes on the typed compiler AST. Every verdict here comes from AI graders, not from people. Nothing here certifies 98 %.
Whether slippage counts as TOD (point T1 of the draft definitions) is **not decided by louis**; the draft's recommendation (it counts) is used
**provisionally**. If louis decides that it does not count, the five swap / liquidity shapes go and HASH_PRIZE and SELLER_PRICE stay.

## Result on unopened contracts
Rule and protocol were fixed first (`PREREG.md`, commit 904eca4). Sanctuary Ethereum mainnet folders 30 to af: 169,836 files, 7,375 candidate files,
7,048 compiled, 3,619 alerts. One alert per new near-duplicate cluster; Opus and Sonnet graded blind; right = both say VULN.

| shape | what alerts | alerts | new clusters | right / graded | 95 % lower bound |
|---|---|---|---|---|---|
| SWAP_ZERO | anybody triggers a swap whose minimum is 0 or 1 | 594 | 243 | **99 / 100** | 95.3 % |
| SWAP_ROLE | the same swap, but only an owner, keeper or fixed contract may call | 741 | 213 | 47 / 50 | 85.2 % |
| FEE_SWAP | fee swap with minimum 0 inside a token transfer | 1,959 | 218 | 47 / 50 | 85.2 % |
| LIQ_ZERO | anybody adds or removes liquidity with minimum 0 | 209 | 89 | 43 / 50 | 75.3 % |
| SWAP_QUOTE | the minimum (or a direct pair swap) is computed from the pool price of the same transaction | 61 | 17 | 13 / 17 | 53.9 % |
| HASH_PRIZE | a payout for whoever reveals the preimage of a stored hash | 48 | 18 | 13 / 18 | 50.2 % |
| SELLER_PRICE | a buyer pays a stored price that the seller can raise, with no buyer limit | 7 | 5 | 3 / 5 | 18.9 % |

- Only SWAP_ZERO has a lower bound above 95 %. Its bound for 98 % would need about 149 clusters without an error, or more with one.
- Decoys: 126 of 416 items. Opus said VULN on 1 of 67 SAFE and missed 1 of 59 VULN; Sonnet 3 (plus one UNSURE) and 1. Both wrong together on 1 SAFE: upper bound 6.9 %,
  so the round is valid under the protocol (limit 10 %). The graders agree on 281 of 290 alerts.
- Two decoy labels are doubtful and are counted against the graders as fixed: V039 swaps along a reversed path that a V2 router rejects, and the
  oracle minimum of S055 is computed from the wrong amount. In both the graders' reason looks right.
- Fee swaps are copies of one template: comparing only the function that holds the call, the 50 graded alerts are 22 clusters. Read 47 / 50 with that in mind (SWAP_ZERO: 90 clusters in 100).
- Gain for an outsider, among alerts judged right: both graders say a real gain in 89 of 99 SWAP_ZERO, 43 of 47 SWAP_ROLE, 38 of 47 FEE_SWAP, 37 of 43 LIQ_ZERO,
  13 of 13 SWAP_QUOTE, 13 of 13 HASH_PRIZE, 3 of 3 SELLER_PRICE. One or both name a condition in another contract or an owner setting in 40 of the 99 SWAP_ZERO.

## The 25 alerts that were not confirmed (`RESULT_alerts.jsonl`, `right: false`)
- The swap can never run: `address[] memory path;` never allocated (A109, A120), a minimum of 990 times the quote (A152), two nested locks (A161), arithmetic that
  always reverts (A167, A178), no ETH left to add (A245).
- A bound the rule does not see: a TWAP deviation check behind a helper (A098), an average-rate check (A225).
- A token created in the same transaction has no pool that others can move (A240, A262; also A242, a new pool).
- Only one person can use the secret, or the payee is fixed by the stored data (A270, A274, A279, A284); a fixed-price sale, not a prize (A283).
- The price is written only when the group is created (A285, A287).
- The caller or a callback is not shown, so a bound may exist there (A115, A151, A157, A175, A234, A252).

None of these was fixed: `tod_typed.py` is still the measured version. A fix needs new contracts before a figure is quoted.

## Real attacks
16 of the 18 open TOD incidents of `real_attacks_v1` whose defect is in the linked source alert, but the rule was written with them at hand, so this is not recall.
Silent: NewFi (minimum mixed with a caller value) and LaEeb (balance comparison after the swap). Held incidents were not opened; their files were skipped by address.

## Data used
Development: folders 00 to 2f. Test, now read: 30 to af. Unopened for this rule: b0 to ff. Overlap with Zellic D3 or other sealed sets could not be checked:
do not train on or certify with these rows before that.

## Files
`tod_typed.py` rule; `test_tod_typed.py` 52 cases (needs `SOLC_DIR`); `PREREG.md` protocol; `RESULT_*.json(l)` verdicts, decoys and cluster counts, without source;
`measure/` scripts as run (absolute paths of the cloud machine) and the graders' instructions. The scripts also need `ai_grading_kit/kit.py` from the project files.
