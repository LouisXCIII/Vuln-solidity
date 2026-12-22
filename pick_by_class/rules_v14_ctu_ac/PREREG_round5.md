# Round 5, written 2026-12-22 before any alert of it was read

Seen so far: only counts per shape of the first 25,729 scanned files. No function, contract name or verdict.

- **Rules**: `ctu_ac.py`, `ac_more.detect()` (so without OPEN_FIXED_MINT) and `facts.py` as at 516f98d. `flat.py` (27ef548) only prepares the text.
- **Pool A**: the 93,341 files of the 216 folders of samples 1 to 4 that `facts.load` could not compile, so that no rule here ever alerted on
  them. The folders are not new, the files are unread. Order: `random.Random(77)`.
- **Pool B**: smart-contract-sanctuary-optimism @ 0fdedeb, all of mainnet, and -arbitrum @ 465b149, mainnet 00-7f: 37,997 distinct files.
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
- **Files**: all 37,997 of pool B, then the first 30,000 of the unscanned part of pool A, each in its recorded order. The last 27,224 stay unscanned.
- Counting, clusters, graders, decoys and reporting as in round 5, with no cap: every new alert is graded, by Opus and Sonnet, both blind. Decoys
  include twins: the same function with a real check hidden in a helper, or with a check that checks nothing; truth from execution.
- Files whose alerts Claude judges wrong before the grades are still sent to the graders and still count.

## Round 6 stopped early, 2026-12-22, before any grading
31,460 of the 67,997 files had been scanned. Claude read the 255 new alerts of the first 28,611 compiled files and judged about 40 wrong. About 25 are one
fault: the `initializer` of OpenZeppelin 5 keeps its flag behind a storage pointer named `$` that is set in assembly, and a word boundary in a regular
expression of `facts.py` does not match before `$`, so the check looked open. No grader was asked. The scanned files are development data.

# Round 7, written before its scan
- **Rules**: the commit that adds this section. Fixed after round 6: that regular expression; `_initialized < n`; a lock that must already be ON
  (`onlyDuringSwap`); a selector compared with a constant; both branches revert; a permit over a hash of the order; callbacks that only approve the
  fixed lender, only delegate to a stored address, or check a stored hash; sends after an assembly call; test and Echidna contracts.
- **Files**: the 36,537 files of round 6 that were not scanned, then the last 27,224 of pool A, so nothing of pool A or B stays unread. Unopened after
  this: arbitrum 80-ff, avalanche, the 16 Ethereum folders.
- Counting, clusters, graders, decoys and reporting as in round 6. Alerts are new against every earlier alert, rounds 5 and 6 included.
- Futility stop as before: if Claude's own reading finds more wrong alerts than the 98 % line allows, that is written down. The alerts are graded
  all the same this time, so that the round ends with a measured number.
