# rules_v14: narrow alerts for Timestamp and Reentrancy (2026-12-22)

Research rule by Claude, off by default (`RULES_V14_TR=0`), not wired into the analyzer. v10 to v13 are unchanged.

| file | what it does |
|---|---|
| `time_reen_typed.py` | the rule: walks each entry function on solc's typed AST, through modifiers, internal and library calls |
| `reen_exec.py` | runs one alerted Reentrancy function: does a second entry at the moment of the call pass the same checks? |
| `test_time_reen_typed.py` | 33 hand-written functions (13 that must alert, 20 that must not) |

## The shapes
- `TIME_V14_RANDOM_PAYOUT`: a hash over `block.timestamp` is reduced with `%`, and the result decides who is paid, how much, which token is
  minted, or whether the payment happens. Not: hashes used as ids, `timestamp % 1 days`, functions only the owner can call.
- `REEN_V14_VALUE` / `REEN_V14_HOOK`: control goes to the caller (a call with value, or the ERC721 / ERC1155 receiver hook of a safe mint)
  after a check on storage slot L and before the write to L that would make the check fail. Not: any lock, a second check that already
  fails, `tx.origin == msg.sender`, owner or role only, ERC721A's own re-entry check, `balance -= x` under checked arithmetic (the outer
  subtraction reverts), an id taken from a counter that is still old (the same id cannot be minted twice), refunds, cooldowns, a
  slot checked again after the call, honeypots that log to an outside contract.

## Fixed before the test sample was opened
- Development data: smart-contract-sanctuary-ethereum @ 015d010, `contracts/mainnet` folders 00 to 2f. Every Reentrancy alert there and about
  120 Timestamp alerts were read while the rule was written.
- Test data: folders 30 to af, functions whose text does not occur in the development folders. Not opened before this commit.
- Alerts are grouped in near-duplicate clusters (4-gram Jaccard >= 0.5 on the function text). One alert per cluster, in random order (seed
  20261222), at most 150 per class.
- Two blind graders on different models (louis chose AI graders on 2026-12-22), definitions of `human_gold_v1/build_kit.DEF` with A23. An
  alert is right only if both say VULN. SAFE, UNSURE and disagreement all count as wrong. Decoys with known answers are mixed in.
- Reported: right / total, one-sided 95 % lower bound (Clopper-Pearson), and every alert that was not confirmed.
- The rule is not changed after the test data is opened. Any later version needs new data.
