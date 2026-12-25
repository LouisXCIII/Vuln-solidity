# PREREG R2, class BadRandomness, ATTEMPT 2 (2026-12-25). Attempt 1 was not valid and gave no result.
Approved by the project's coordinator, not by louis in person. If this attempt is not valid either, stop and report; no attempt 3 without louis.
Unchanged from PREREG_R2_C4.md: definition, graders, kit, marks V, G1, G2, allowed misses, pool, order of the clusters. `DEFINITIONS_given_to_graders.md` is byte for byte the same. The gap about expired hashes is known and stays open.

## Rule P, page sufficiency (new; by code, `page_check.py`; the same rule for known items and for the sample)
If the file has external or public state-changing functions of the deployed contract that reach the judged function, the page must show at least one. If there is none, the judged function must itself be external or public. The page must be built for the deployed contract. Pages that fail are not graded.
Effect on the sample: candidates defined in a library or in a separate helper contract, and helpers whose user is not in the file, are skipped and counted. The result speaks only for candidates that can be judged from one file.

## Known VULN items: all 23 were checked again, not only the missed ones
`prove.py` compiles the contract as published and with the chain attributes inside the judged function pinned to constants, makes random owner and stranger set-up calls, then repeats one stranger's call from the same state in blocks that differ only in prevrandao, timestamp or number. PROVEN = token id, token amount, token receiver or ETH payout differs in the published version and not in the pinned one.
- An item leaves only if its page fails rule P. Four do: kv_05ea5336c7 (proven, but the page tool cannot show users of a library function), kv_17b19c70bf, kv_21c8e4abf7, kv_93f5813b47.
- Running proved no old answer wrong. Items that could not be proven stay with the CrySol authors' label, among them kv_a150539e9b, which one grader missed in attempt 1.
- 19 remain. 11 new ones are added, so the class has the 30 first planned: the first in job order (seed 20261227) that are PROVEN, without an owner or role check in the entry or judged function (checked by code, then the 11 were looked over by Claude before locking: one, kx_0f324b2bc7, needed an owner approval and led to this wording), whose page passes rule P and shows that entry, one per cluster, from no cluster used before.
## Known SAFE items
63 as before. Three guarded items whose page fails rule P (kg_6eb57d7147, kg_0b3a8c7703, kg_2a37cd1e28) are replaced by three new ones made the same way. The 10 vulnerable and 24 safe Timestamp items stay.
## Order of work
Known items are built and their hash committed BEFORE the sample is drawn. The 50 new samples continue the cluster order of attempt 1 after the last cluster it reached; none of its clusters is reused.
