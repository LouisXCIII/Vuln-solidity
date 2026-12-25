# Label batch 1, BadRandomness (2026-12-25). louis chose "Nhận ghế, làm lô 300 ứng viên" on the card, 22:28 local time
Definition v3 and pages of R2 attempt 3, unchanged. Two blind graders (Opus, Sonnet), a new session per batch folder, `ai_grading_kit/kit.py`.
- Candidates: the next 300 clusters in the fixed cluster order after attempt 3 that pass the same page rules. One function per cluster.
- Known items: the 101 of attempt 3, all kept, plus 14 vulnerable ones PROVEN by `prove.py` and 14 safe ones with an inserted fixed-caller check, made by the same rules from unused clusters. 129 of 429 items = 30 %.
- Valid only if each grader is wrong on at most 10 % of the known items on each side, over the whole run and for this class alone. If not valid, no label is issued.
- Label VULN: both graders VULN. Label SAFE: both SAFE and neither marks EXTERNAL. Everything else gets no label.
- Every row has weight 0, provenance AI_GRADED_2, until local has run eval-gold and sealed function_key and louis approves training.
- After grading, `prove.py` is run on the VULN rows. PROVEN is recorded as extra evidence; a row that cannot be proven keeps its label, because most failures are contracts that cannot be set up alone.
- Known weak point: the regex picks the candidates, so SAFE rows are hard negatives of this regex, not typical safe code.
