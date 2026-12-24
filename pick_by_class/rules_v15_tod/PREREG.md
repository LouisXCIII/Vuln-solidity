# TOD rules v15: fixed before the test contracts are opened (2026-12-22)

Rule: `tod_typed.py`, sha256 `e0a23e5102421ea2...`, the version of the commit that adds this file. It is not changed until every number below is written down.
Definition: `DEF['TOD']` + A11 + A23 (`human_gold_v1`), as in the draft `definitions_v2`. Whether slippage counts as TOD (point T1) is **not decided by louis**;
the draft's recommendation (it counts) is used. Every shape is graded and reported alone, so that another decision only removes shapes.

## Data
- `tintinweb/smart-contract-sanctuary-ethereum` @ 015d010, `contracts/mainnet`. Development: 00 to 2f (read). Test: **30 to af**. b0 to ff stay unopened for this rule.
- Files of incidents that are not marked dev in `real_attacks_v1/split*.jsonl` are skipped by address, in both parts.
- A function seen in development, or in one near-duplicate cluster with a development alert, is left out.
- Overlap with Zellic D3 and other sealed sets cannot be checked here: no row may be used for certification or training.

## Sample
- Cluster = 4-gram Jaccard >= 0.5 on the text of the functions on the path from the entry to the call. One alert per cluster, seed 20261225.
- At most: SWAP_ZERO 100, all other shapes 50 each (or all there are).
- Also reported: how many clusters are left when only the function that holds the call is compared. Fee swaps are copies of one template, so for them that is the
  honest measure of independence.

## Grading
- Two graders on different models (Opus, Sonnet), a new session per batch, blind to the rule, to each other and to the existence of decoys. Every item shows the
  entry, every modifier and helper it reaches and the state it touches, from the start. No item is graded twice. Right = both say VULN; SAFE, UNSURE and
  disagreement are wrong.
- After the verdict the graders say what an attacker gains and what must be true of another contract. This never changes the verdict.
- Decoys: at least 61 SAFE, 30 VULN and 30 % of all items. SAFE decoys are near twins of real alerts in which one edit adds a working bound (a caller minimum passed
  to the swap, a check of the received amount, an oracle minimum, a hash that contains the sender, a buyer limit). The answer is known from the edit and the compiler AST,
  not from an AI verdict. VULN decoys are development alerts of the plain form, read by Claude.
- If a grader misses more than 10 % of the decoys on one side, or the upper bound of the shared miss rate is above 10 %, the round is **not valid**.
- Reported per shape: right / total and the one-sided 95 % lower bound (Clopper-Pearson), "by AI grading". No pooled number is quoted alone.

## Recall
The open TOD incidents of `real_attacks_v1` were used while writing the rule (16 of the 18 with the defect in the linked source alert): development only. The held incidents are not touched.
