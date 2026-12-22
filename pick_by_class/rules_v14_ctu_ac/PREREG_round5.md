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

## Stopped early, 2026-12-22, before any grading
After 36,117 files of pool A (191 new alerts) Claude read all of them and judged about 12 wrong, so the 98 % line could no longer be met whatever
the graders said (at most 3 in 500). No grader was asked. Pool A up to that point is development data. The other 57,224 files of pool A and all of
pool B had not been scanned.

# Round 6, written before its scan
- **Rules**: the commit that adds this section (`ctu_ac.py`, `ac_more.detect()`, `facts.py`, `flat.py`).
- **Files**: all 37,996 of pool B, then the first 30,000 of the unscanned part of pool A, each in its recorded order. The last 27,224 stay unscanned.
- Counting, clusters, graders, decoys and reporting as in round 5, with no cap: every new alert is graded, by Opus and Sonnet, both blind. Decoys
  include twins: the same function with a real check hidden in a helper, or with a check that checks nothing; truth from execution.
- Files whose alerts Claude judges wrong before the grades are still sent to the graders and still count.
