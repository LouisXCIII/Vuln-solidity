# R2, BadRandomness, ATTEMPT 3 (2026-12-25): valid run, the changed definition PASSES, by AI grading
Quote it with its history: attempt 1 was not valid, attempt 2 failed (42 of 50), attempt 3 uses a CHANGED definition, fuller pages and a new sample. Two blind AI graders (Opus, Sonnet), 151 items: 50 new samples, 101 with a known answer. Locked before sampling: PREREG_R2_C4_attempt3.md. No person checked the verdicts.

| Mark | Needed | Got | |
|---|---|---|---|
| V, safe known items called VULN, each grader | at most 6 of 61 | 0 and 0 | met |
| V, vulnerable known items missed, whole run | at most 4 of 40 | 3 and 3 | met |
| V, the same for this class alone | at most 3 of 30 | 3 and 3 | met, exactly at the limit |
| G1, same definite verdict from both | at least 45 of 50 | 48 (95 % interval 86 to 99 %) | **met** |
| G1s, strict: EXTERNAL counted as undecided | reported, 45 for the plain wording | 45 (79 to 96 %) | met, exactly at the limit |
| G2, regex usable as a label by itself | at least 45 of 50 VULN | 21 | not met |

AC1 0.95. Samples: 21 VULN from both, 27 SAFE from both (3 of them EXTERNAL), 2 contradictions (e4_03, e4_33).

## Weak points
- Both graders missed the same two NFT contracts (kv_5754f44bc9, kv_0ee6cf27b1), and Sonnet a third (kv_4668e1ab5e). The CrySol authors call them weak randomness; under the new EXTERNAL rule a trait number that is only stored is SAFE. The changed definition is therefore narrower than the authors' one and leaves such cases out. EXTERNAL rows must not become SAFE labels.
- kv_a150539e9b (password salt) was missed by Opus again.
- G1 is 48 of 50 in one sample; the lower end of its interval is below 0.9.
- 30 further clusters were skipped for each 50 graded because the page was not sufficient or only another contract can start the draw. The result covers only candidates that can be judged from one file.

## What it means
- The definition can be used to label candidates ONE BY ONE with two blind graders. The regex alone is right in about 42 % of cases (29 to 56 %) and is not a label.
- Expected supply: about 500 vulnerable clusters among the 1,907 (about 350 to 670), before the eval-gold and function_key screens on the local machine.
- louis decides the seat. No weight, no training. The 50 samples may not be used later to measure a detector of this class.
