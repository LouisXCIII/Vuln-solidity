# R2, BadRandomness, ATTEMPT 2 (2026-12-25): valid run, the class DOES NOT PASS
Two blind AI graders (Opus, Sonnet), 153 items: 50 newly sampled, 103 with a known answer. Protocol locked before sampling: PREREG_R2_C4_attempt2.md. Attempt 1 was not valid. No person checked the verdicts.

| Mark | Needed | Got | |
|---|---|---|---|
| V, safe known items called VULN, each grader | at most 6 of 63 | 0 and 0 | met |
| V, vulnerable known items missed, whole run | at most 4 of 40 | 1 and 1 | met |
| V, the same for this class alone | at most 3 of 30 | 1 and 1 | met |
| G1, same definite verdict from both | at least 45 of 50 | 42 (95 % interval 72 to 92 %) | **not met** |
| G2, regex usable as a label by itself | at least 45 of 50 VULN | 24 | not met, as expected |

Agreement: AC1 0.83. Samples: 24 VULN from both, 18 SAFE from both, 8 without a common definite verdict.
The one known item both graders missed is kv_a150539e9b (the number is only a password salt). It stays counted as a miss.

## The 8 undecided samples
- Six hang on code outside the page, mostly another contract: d4_12, d4_22, d4_42, d4_44, d4_48, d4_50. Rule P does not catch this.
- d4_06: who gains when the hash of a future block expires; the definition is silent, known since attempt 1.
- d4_33: the number is an identifier and also a stored seed.
In 6 of the 8 at least one grader said UNSURE; only d4_06 and d4_33 are open contradictions.

## What the supply looks like
48 % of the graded samples are VULN from both (35 to 62 %). For each 50 graded pages, 18 clusters were skipped because no sufficient page could be built. Applied to the 1,907 clean clusters this gives roughly 670 vulnerable clusters that can be graded (about 490 to 860). An estimate from one sample of 50, before the screens that only local can run.

## Standing
No seat, no weight, no training. The 50 samples may not be used later to measure a detector of this class.
