# Handoff → local agent: on-chain victim fetch (clone-proof GOLD-ONCHAIN)

Pipeline: `fetch_etherscan_victims.py` — fetch verified source for exploit-victim addresses via the
**Etherscan V2 multichain API**, map root-cause → CL10, emit a provenance+hash manifest. Post-2023
victims are disjoint from the pre-2023 train → clone-free holdout-eligible gold (the fix for the
Phase-1 collapse), on-chain-witnessed = strongest tier.

## Cloud validated
Connectivity to `api.etherscan.io/v2` works through the proxy; the script's parsing + manifest +
resume all run (tested on 2 dfhl addresses). It needs a **real `ETHERSCAN_API_KEY`** (query-param
auth → `request_credential`'s header injection does NOT fit, so cloud could not do a real fetch;
local has a key and already fetched the dfhl sources this way). Note: Etherscan returned an
`agent_help` hint that AI agents can use a **keyless MCP endpoint** `https://mcp-keyless.etherscan.io/mcp`
(rate-limited) — an option if no key.

## Input (local provides from the trackers)
`--victims` JSONL/CSV with: `chainid` (1 eth / 56 bsc / 137 polygon / 42161 arb / 8453 base / 10 op),
`address`, `root_cause` (free text), `date` (YYYY-MM), `source` (tracker). Build it from:
- **DefiLlama hacks**, **De.fi Rekt** (per-incident category incl Access Control), **Immunefi**,
  **Chainsec**, **Halborn Top-100**, **DeFiHackLabs 2024–2026** (248 already indexed locally — the
  newer entries are prime post-2023 clone-proof victims).
Keep only 2024–2026 incidents for maximal clone-freeness; AccessControl + Reentrancy first.

## Run
`ETHERSCAN_API_KEY=... python3 -I fetch_etherscan_victims.py --victims v.jsonl --outdir /tmp/vsrc`
Resumable (skips fetched addresses), ~4 req/s (free-tier safe), retries key/rate errors.

## Output + gates
`ENRICH_onchain_victims_manifest.jsonl` (metadata; source saved to --outdir, provenance+hash).
Tier GOLD-ONCHAIN. Before counting toward holdout-eligibility:
- **Dedup vs train** (should be ~0 for post-2023) + protected + holdout by abstract-hash/address.
- **Confirm root_cause → CL10** on the materialized source (the tracker's wording is a hint, not a
  verified label — adjudicate the mechanism, e.g. an "access control" hack must be an unprotected
  privileged op, not an oracle/logic bug mislabeled).
- Multi-contract victims: pick the contract that holds the exploited mechanism.

## Why this is the lever
Pre-2023 academic corpora are saturated into train → their gold is clone-burned. 2024–2026 on-chain
victims are disjoint AND self-witnessing → they add holdout-eligible gold for AccessControl /
Reentrancy / DoS / CTU without touching train. Report the post-fetch holdout-eligible table.
