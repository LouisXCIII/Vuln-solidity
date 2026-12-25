# Result, label batch 1, BadRandomness: NOT VALID by its own rule. No label is issued.
300 new clusters + 129 known items, graded blind by Opus and Sonnet, 36 fresh sessions, about 4.7M tokens. Rule locked in commit 196a0fa.

| check (limit 10 %) | Opus | Sonnet |
|---|---|---|
| safe items called VULN, all | 0 / 75 | 0 / 75 |
| vulnerable items missed, all | 4 / 54 = 7.4 % | 5 / 54 = 9.3 % |
| vulnerable items missed, this class | 4 / 44 = 9.1 % | **5 / 44 = 11.4 %, over the limit** |

One miss too many. The missed ones: kv_5754f44bc9, kv_0ee6cf27b1, kv_a150539e9b (missed by both, as in attempt 3), kx_3aabd70bc0 (both), kx_70e1163f18 (Sonnet).
Both kx items are new in this batch and were chosen by Claude. The run proves that the token id follows the block, not that the id decides anything of value. The definition calls a plain identifier SAFE, so the answer key itself is doubtful there. This was seen only after grading, so it does not repair the batch: leaving these items out now would be changing the key to fit the result.

What the graders said on the 300, for information only: both VULN 134, both SAFE 152 (33 of them marked EXTERNAL by at least one grader, so 119 usable), 14 undecided. Agreement 286 / 300, AC1 0.94.
The misses bear on the SAFE side: a vulnerable function may have been called safe. The VULN side had no false alarm (0 of 75, of which 51 of this class).
Update 2026-12-26: after louis said the internal rules may change, the coordinator chose to keep the 134 both-VULN rows at weight 0: `labels_b1_vuln_RELAXED.jsonl`. Each row says the rule was relaxed after the result was seen. Run check of the 134: 15 PROVEN, 8 only storage differs, 43 no difference found, 51 the call never succeeds, 17 do not compile. PROVEN means a token id, amount, receiver or payout follows the block, not that it has value. No SAFE labels.

`verdicts_b1_NOT_VALID.jsonl` holds all verdicts with batch_valid false and weight 0. Do not build labels from it unless louis decides so.
