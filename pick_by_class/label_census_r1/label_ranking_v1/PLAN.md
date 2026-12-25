# Label ranking v1, plan (written before grading, 2026-12-26 local time)
Purpose: compare candidate classes as training labels. No pass or fail, no certification.
- 30 random clean clusters for each of C1, C2, C3, C6, C7, C8 (seed 20261240), one function each, Opus and Sonnet blind. Definitions in DEFINITIONS.md.
- Share vulnerable = both graders VULN / 30, with a 95 % Wilson interval; estimated vulnerable clusters = that share x clean clusters x share of clusters that give a usable page.
- Label quality = agreement of the two graders and AC1. Visibility = share of VULN rows that both mark LOCAL. Harm = the lower of the two marks.
- 11 known items (C3 and C8 only, owner check removed or left in place) are a rough look at the graders, too few to prove a miss rate. C1, C2, C6 and C7 have none.
- C4 uses R2 attempt 3 and batch 1. The ten old classes use numbers already recorded; nothing is graded again.

Outcome: grading stopped. Safety filters ended all 8 Opus and 6 of 8 Sonnet sessions. No numbers from it are used.
