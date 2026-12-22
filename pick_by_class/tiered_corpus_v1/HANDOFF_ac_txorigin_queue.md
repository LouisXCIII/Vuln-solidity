# Handoff → local: AccessControl adjudication queue (SWC-115 tx.origin auth)

Files: `ADJUDICATE_ac_txorigin_queue.jsonl` (357 unique families, priority-ordered) ·
`VICTIMS_ac_txorigin_for_fetch.jsonl` (same addresses, fetch format) · `build_ac_txorigin_queue.py`.

## What it is
smartcheck's only access-control rule is `SOLIDITY_TX_ORIGIN`, calibrated at conservative PPV ~0.59
(`RESEARCH_weak_label_calibration.md`; n=23 positives → wide CI). Queue = all SmartBugs-wild
contracts it flags, duplicate groups collapsed (738 contracts → 357 families), CGT-labelled removed.
Priority: number of other tools also flagging access_control (3: 4, 2: 46, 1: 124, 0: 183), then
tx.origin hit count. Expected ~211 real VULN at 0.59.

**Cloud pilot (heuristic, NOT adjudication)** on the 41 queue contracts with source on cloud:
27 use tx.origin in an authorization condition, 4 act on tx.origin's funds, 2 are pure EOA checks,
10 assign owner=tx.origin → ~66–75% likely-vulnerable usage, consistent with ~0.59.

## Rubric (for rater 1 / rater 2)
- **VULN**: tx.origin gates a privileged or state-changing action (`require(tx.origin == owner)`,
  admin/withdraw/ownership change), OR the contract acts on tx.origin's funds/balances
  (`transferFrom(tx.origin, …)`, `balances[tx.origin] -= …`) → phishing via an intermediate contract.
- **SAFE**: only `tx.origin == msg.sender` (EOA check), logging/events, or non-privileged use.
- **Usually SAFE**: `owner = tx.origin` in the constructor (deployer) unless ownership can later be
  re-taken via tx.origin.

## How to run
Source: local already has the SmartBugs-wild sources; otherwise fetch with
`fetch_etherscan_victims.py --victims VICTIMS_ac_txorigin_for_fetch.jsonl` (needs Etherscan key).
Same flow as CTU/AC: rater 1 on all, rater 2 on VULN/UNSURE + 15% of SAFE, tie-break. 357 items —
cheap next to the 4,330-item withdrawal batch, and about 2× the miner's yield (0.59 vs 0.31).

## Caveats
- **Train gold only**: these contracts are in SmartBugs-wild (already in train) → not holdout.
- **Subtype dominance**: this is one AC subtype (SWC-115). Cap or balance it against the miner's
  unprotected-privileged-op positives so the AC head doesn't learn "AC = tx.origin".
- Dedup vs protected lists (local) before use. Agent-gold still needs a human-review sample for gold.
