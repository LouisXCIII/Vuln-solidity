# PREREG R2, class BadRandomness (C4 as amended). Written before any sample is drawn or read.
Question: can two blind graders decide this class reliably, and what share of the regex candidates is really vulnerable?

## Sample
- Pool: clean C4 clusters of `cand_keys.jsonl.gz` (pattern A1), minus clusters that share a function, or Jaccard >= 0.5, with a known-answer item.
- Clusters are shuffled with seed 20261225. For each cluster one function and one of its addresses is drawn with the same generator.
- The page is built by `v2.4/grading_context/context_page.py` from the whole source file. An incomplete page is not graded; the next cluster is taken and the skip is counted. The first 50 complete pages form the sample.
- Not yet screened when drawn: eval-gold carves and sealed function_key (local only). If local finds a sampled function there, it stays in this audit and never becomes a label.

## Known-answer items (honeypots), answers not from an AI verdict
- VULN, at least 30: contracts that the CrySol authors marked T for Weak_Randomness_From_Hashing_Chain_Attributes and that hold exactly one candidate function. One per code cluster.
- SAFE, at least 61: (a) other contracts of that T list, with `require(msg.sender == <fixed address>)` inserted at the start of every external or public function that changes state, so no stranger can start the draw; (b) real functions whose whole body only returns or stores one raw chain attribute, never used elsewhere in the file (true by syntax); (c) safe Timestamp samples of `v2.4/grading_context/known_samples.jsonl` that have an answer from the syntax tree, judged here as Timestamp, together with 10 vulnerable Timestamp samples of the same file, so that the class name gives nothing away.
- Graders are not told that such items exist.

## Graders
Two graders on different models (Opus, Sonnet), a new session per batch, only the batch folder, comments removed. Protocol and scoring by `ai_grading_kit/kit.py`.

## Marks, fixed now
- V (valid run): each grader is wrong on at most 10 % of the known items on each side, UNSURE counted as wrong. Otherwise there is no result.
- G1 (decidable): at least 45 of the 50 samples get the same VULN or SAFE from both graders. This is our reading of "label-grade >= 0.9" in the census order for a class definition; the order does not spell it out.
- G2 (pattern usable as a label by itself): at least 45 of 50 are VULN from both. Expected to fail for a regex. If it fails, a label needs grading item by item.
- Reported in any case: share VULN from both, with a 95 % interval, and the number of vulnerable clusters this implies.
- Passing gives no weight to any label and starts no training. The 50 sampled functions may not be used later to measure a detector of this class.

## Addendum 1 (2026-12-25, before any sample was drawn)
- Only 23 of the 56 available CrySol T contracts give a usable VULN item: 5 have no source here, 20 have no single candidate function under our filter, 5 are repeats of a cluster, 3 have an incomplete page. All 23 are used. With the 10 vulnerable Timestamp items the run has 33 VULN known items (kit minimum 30), and the class has 23 on that side (`decoys.py` minimum 20). The "at least 30" above is replaced by this.
- SAFE (a) is therefore built from other candidate functions of `label_candidates_v1`, from clusters not used elsewhere, not from the T list. The inserted check makes the answer SAFE whatever the original was. Planned: 26 of (a), up to 15 of (b), the rest up to 63 from (c).
- V is applied to the class BadRandomness alone as well as to the whole run.
