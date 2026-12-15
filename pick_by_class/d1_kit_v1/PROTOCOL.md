# D1 - calibration of the agent-gold error (prepared 2026-12-15; NOT run - no independent adjudicator)

Question: how often is an item the two gold raters AGREE on wrong, judged by an adjudicator independent of them?
Corpus: Zellic smart-contract-fiesta, random sample (seed 20261215), the 1,569 contracts fully downloaded at build time;
never used to design or tune any rule, never rated. Public / external state-changing functions outside vendored libraries
(OpenZeppelin, Chainlink, Uniswap, solmate, forge-std), >= 20 tokens, ONE item per family (abstract hash).
Strata = class x {firing, decoy}. Firing = the project's anchor rules / class text anchors fire (used only to stratify,
never shown); decoy = no anchor of any class fires, asked about the stratum's class. Seed 20261216; scarce classes filled
first, every family used once across the whole kit.
Files: full/items.jsonl (1,794) and pilot/items.jsonl (196 = 14 per stratum) - item id, question, class, solc, function,
whole contract file; full/KEY_do_not_give_to_raters.json, pilot/KEY... - stratum, fired anchors, hashes. pool.json - all
5,670 candidate functions with exact / abstract hashes.
Before rating (local / formal machine):
 1. drop every item whose exact or abstract hash matches hashes_v1.tsv, any PROTECTED set, or any item of any kit already rated
    (v1-v5, wave 1); report the drop per stratum.
 2. DEFINITIONS.md = the frozen local definitions (IntegerOU exploitable by an untrusted actor, ...), identical for all raters.
 3. Raters A, B = the current gold raters, blind, as in the gate. Adjudicator C = a human or a model from ANOTHER provider,
    blind to A / B and to the strata; Claude / the two gold models are not C.
 4. Per class and stratum: n = items A and B agree on; x = those C judges differently; one-sided 95% Clopper-Pearson upper
    bound on x / n. A stratum PASSES only if the bound <= 2% (with x = 0 that needs n >= 149 independent items); otherwise
    underpowered or failed. The pooled pilot is a pilot only: it certifies no class.

## Files in this directory (committed 2026-12-15 at the user's request)
* full/items.jsonl.gz (1,794 items), pilot/items.jsonl.gz (196) - give ONLY these, with DEFINITIONS.md, to raters A, B and
  adjudicator C (each in its own folder, no repository / git / key access, as in the local gate).
* full/KEY_do_not_give_to_raters.json, pilot/KEY_do_not_give_to_raters.json - strata, fired anchors, hashes; for the scorer only.
* pool.json.gz - the 5,670 candidate functions with exact / abstract hashes (for the protected-set / rated-kit filter).
* d1_build.py, d1_kit.py - the builders (read the Zellic sample under /home/user/datasets_ext/fiesta_sample on the cloud
  machine; seeds 20261215 / 20261216).
Source: Zellic "smart-contract-fiesta" (Hugging Face; verified Ethereum mainnet source as of block 16,860,349; no licence on the
card - third-party code, attribute Zellic, research use only). Status: NOT filtered against protected sets or rated kits yet;
no adjudicator independent of the two gold raters exists yet - D1 cannot conclude until both are done.
