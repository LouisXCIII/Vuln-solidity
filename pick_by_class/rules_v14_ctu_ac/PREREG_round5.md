# Round 5, written 2026-12-22 before any alert of it was read

Seen so far: only counts per shape of the first 25,729 scanned files. No function, contract name or verdict.

- **Rules**: `ctu_ac.py`, `ac_more.detect()` (so without OPEN_FIXED_MINT) and `facts.py` as at 516f98d. `flat.py` (27ef548) only prepares the text.
- **Pool A**: the 93,341 files of the 216 folders of samples 1 to 4 that `facts.load` could not compile, so that no rule here ever alerted on
  them. The folders are not new, the files are unread. Order: `random.Random(77)`.
- **Pool B**: smart-contract-sanctuary-optimism @ 0fdedeb, all of mainnet, and -arbitrum @ 465b149, mainnet 00-7f: 37,996 distinct files.
  Order: `random.Random(78)`. Not opened: arbitrum 80-ff, avalanche, and the 16 Ethereum folders.
- Files of incidents held in PR 22 are removed by address and by equal text before the scan.
- **Counted**: alerts whose function text was not alerted on before (same shape), one per text. Clusters: 4-gram Jaccard >= 0.5 within a shape;
  a cluster that contains an older alert is not counted for the bound.
- **Judged by** Opus and Sonnet, blind, one at a time, with decoys that have known answers. Confirmed = both say VULN. Disagreement, SAFE and UNSURE
  count as not confirmed. Claude reads every alert too, before the grades, and reports both. No alert is removed after grading.
- **Reported**: A and B apart and together, per class, per shape, clusters, one-sided 95 % lower bound. The 98 % line of the project (200 clusters
  with 0, 313 with 1, 500 with 3 not confirmed) is checked in the order A then B, and is at best "98 % by AI grading" for these two classes.
- If more than 320 new alerts appear, the first 320 in that order are graded, plus every CallToUnknown alert (reported apart).
