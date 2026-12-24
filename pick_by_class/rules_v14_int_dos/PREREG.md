# Rules v14 for IntegerOU and DoS: fixed before the measurement data is read (2026-12-22)

Rule: `int_dos.py`, `symwalk.py` and `facts.py` of the commit that adds this file. They are not changed until every number below is written down.

## Data
- `tintinweb/smart-contract-sanctuary-ethereum` @ 015d010, `contracts/mainnet`.
- Development: folders 00 to 0f (2,920 files with a candidate function), and five real incidents (SmartMesh, Akutar, Poolz, Pandora, LW).
- Measurement: folders 10 to 6f. A function whose text already occurs in an earlier folder is left out, and so is a cluster that holds a
  development alert. Seen before this file was committed: the number of files and candidate functions from the text prefilter, and compiler
  errors. No contract, alert or name. Other threads read some of these folders for other classes; nothing of that was used here.
- Not D3, not a sealed or holdout set. Overlap with them cannot be checked here, so no row of this round may be used for certification.

## Sample
One alert per cluster (4-gram Jaccard >= 0.5 on the text of the alerted function), random order, seed 20261225, at most 150 per class.
If a class has fewer clusters, all of them are graded and the small number is reported as it is.

## Grading
- Every item shows the whole function, every modifier, helper and library function it reaches, the state, and the other functions that write
  this state. What does not fit is listed by name. **No item is graded a second time.** UNSURE counts as wrong.
- Two graders on different models (Opus, Sonnet), a new session per batch, blind to the rule, to each other and to the existence of decoys. The
  definitions are those of `ai_grading_kit/DEFINITIONS.md`. Right = both say VULN. Everything else is wrong. No third opinion.
- Decoys: at least 30 % of all items, at least 61 SAFE and 30 VULN, from the development folders, with an answer that does not come from an
  AI grader: an overflow confirmed by running the byte code; z3 proof that no wrap is possible; a repaired copy of a real alert; payments whose
  only receiver is the caller or the caller's own list; development alerts of the DoS shapes (compiler tree plus Claude's reading, named as such).
  Built before the freeze: 119 decoys, 73 SAFE and 46 VULN (`measure/decoys_with_answers.jsonl`, never shown to a grader). If the sample is so
  large that 119 is less than 30 %, the sample is cut at the end of its random order.
- The kit's rule stands: a grader that misses more than 10 % of the decoys on a side, or a bound on shared misses above 10 %, makes the round
  **not valid**, whatever the alerts say. A decoy is only taken out if its recorded answer is shown wrong by a mechanical test.
- Reported per class: right / total, one-sided 95 % lower bound (Clopper-Pearson), and every alert that was not confirmed. "At least 98 %" is only
  said if the lower bound reaches 98 % (149 with no miss, 236 with one). All results are "by AI grading".
- `int_exec.py` runs every sampled IntegerOU alert. It is reported beside the result and cannot turn a wrong alert into a right one.

## Known limits, stated in advance
- The rule stays silent when the solver or a file runs out of its limit, so a rerun can differ by a few alerts. The alert list of the measured
  run is stored.
- Recall is not measured. Of the five incidents, four are caught, but the rule was changed while looking at three of them.
