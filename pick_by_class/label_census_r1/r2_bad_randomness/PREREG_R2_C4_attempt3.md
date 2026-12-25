# PREREG R2, class BadRandomness, ATTEMPT 3 (2026-12-25). louis chose "Sửa định nghĩa, làm lần 3" on the card, 22:19 local time.
Attempt 1 was not valid. Attempt 2 was valid and failed (42 of 50, 45 needed). This attempt changes the definition and the pages, so it answers a new question: is the CHANGED definition decidable? Always quote it with attempts 1 and 2.
Unchanged: graders, kit, marks V, G1 (45 of 50 with the same VULN or SAFE), G2, pool, cluster order, rule P.

## Changes, made after reading the notes of attempts 1 and 2 (100 samples, development data now)
1. Definition v3 (`DEFINITION_BadRandomness_v3.md`): a rule for expired hashes, appointed minters count as a role, an identifier that also feeds a draw is judged by the draw, and a number that is only stored or handed to another contract without any shown use is SAFE with the note EXTERNAL.
2. Pages (`page3.py`): they also show the functions that read what the judged function or its callers store, and the functions that write what the callers read. The old page tool left these out.
3. Skipped before grading: candidates that only another contract can start (`gate3`, sender compared with a state variable that has no role name). On the 100 old samples this skips 3.
A further filter ("result stored, no use in this contract") was tried on the old samples and dropped: it removed 10 items that both graders had decided and one that they had not.

## EXTERNAL makes G1 easier, so it is reported openly
Rows with EXTERNAL count as SAFE for G1. Reported beside it: G1s, the strict count, in which a SAFE marked EXTERNAL by either grader is undecided. If G1 passes and G1s does not, the result must be worded "passes only with the EXTERNAL rule". EXTERNAL rows never become SAFE labels.

## Known items
The same as in attempt 2, pages rebuilt with `page3.py` for this class; an item leaves only if its page fails rule P, `gate3` or the 60,000 character limit. kv_a150539e9b stays VULN. Two readers leave (kr_9e265aed08, kr_d2fa32593a): the value they store is read by another function, so "used nowhere" is not proven. Left: 30 vulnerable and 37 safe of this class, 10 and 24 Timestamp; 61 safe in all, the kit's minimum. Locked and committed before the sample is drawn. The sample continues the cluster order after attempt 2.
If this attempt fails or is not valid, the class stays silent. No attempt 4.
