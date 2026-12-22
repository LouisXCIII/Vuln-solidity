# signature_v2_exec: can signatures be learned from labels that no rule of ours made? (2026-12-22)

**Answer: yes for learning, no for labelling data.** With labels from running code, a learner rebuilt the UnusedReturn rule on its own but did
not beat it. For AccessControl its signatures were right on 22 of 29 function families, against 23 of 24 for the hand-written rule, and they do
not pass the gate. No signature from here may label training data. The useful product is the labeller itself: it points at real open
functions that the hand-written rule misses.

New files only; nothing imports this folder. Public contracts only (smart-contract-sanctuary-ethereum @ 015d0105). No D3, sealed set or v2.2 row
was used, and the result does not count towards the 98 % goal. **Every reading below is Claude's**, who also wrote the learner: not
independent and not human. The folders may overlap D3, so deduplicate before any other use.

## Design
1. `stranger_exec.py` deploys each contract as OWNER and lets a stranger call every state-changing function in a local EVM.
   EFFECT = the stranger gains a role, ether or tokens, destroys the contract, or someone else loses tokens. GUARDED = OWNER can, the stranger cannot.
   OPEN = the call works and nothing is gained; this is weak evidence only. 18 functions with a known answer: `test_stranger_exec.py`.
2. `feats.py`, `feats_call.py` describe a function by sources, checks and sinks from the typed AST. No rule is called and no name is used.
3. `siglearn.py`, `bank.py` learn short AND-conditions. One vote per family of near-copies; calibration on families that discovery never saw.
4. The bank is committed before the test folders are run (`PREREG_2026-12-22.md`, `PREREG_ADDENDUM_AC_2026-12-22.md`), and families seen in learning are removed from the test.

## UnusedReturn (control)
Learned: "the call is a bare statement, and no later condition reads an external value". Test: 10 folders, 849 new families.

| | right / fired families by the run | after reading |
|---|---|---|
| learned signature | 424 / 425 | about 403 / 425 (94.8 %) |
| rule v13, 4ae8fc8 | 433 / 434 | not re-read here |

16 families were found only by the signature. I read the 22 families on which the rule is silent: one is a real new case (ProxyContributor), the
other 21 are swaps, joins and withdrawals where the next call would revert without the tokens. The run cannot see that, because its stub
contracts always succeed. **The signature learned the blind spot of its labels.**

## AccessControl
Learning: 155 folders planned, about 70,500 files finished, 85,000 distinct functions, 171 with an effect. A loose first pass listed 134
OPEN families that look like positives. Read one by one: 44 real, 15 unclear, 75 safe. After that correction the bank has 5 signatures. The
trainer of `learned_signature_v1` keeps none on the same rows.

Test: 55 folders, 39,590 files, 55,842 distinct functions, 103 new families judged.

| | right / fired families | 95 % lower bound | after also reading the EFFECT rows |
|---|---|---|---|
| bank, 5 signatures | 22 / 29 (75.9 %) | 59.4 % | 19 / 29 |
| ... where rule be6911e is silent | 15 / 22 | 48.5 % | 12 / 22 |
| rule be6911e (PR 24) | 23 / 24 (95.8 %) | 81.7 % | 23 / 24 |
| newest rules, dc5ee74 (PR 24) | 49 / 51 (96.1 %) | 88.2 % | 49 / 51 |

- The gate asks for a lower bound of 80 %, also where the rule is silent. **Not passed.** The best single signature (misnamed constructor) has 14 / 18.
- The rule columns favour the rule: these folders were read for it before. Its alerts here are what is left after removing families seen in
  learning, CallToUnknown alerts, and 3 `tx.origin` alerts, which this run cannot judge. They are not a new measurement of the rule.
- **The label itself is noisy.** Of 46 EFFECT families in the test, 26 are real, 13 are unclear (helpers that hold nothing between calls, first-caller
  setup, test tokens) and 7 are wrong (a stub answered for another contract, a sale, a paid service). So "the run saw an effect" is 26 / 46 on new families.
- Of the 26 real ones the bank finds 7, the newest rules find 8, and 14 are found by neither.

## What this says about automatic labelling
- A signature is only as good as its labels: it copies what the labeller cannot see. Labels made by our rules copy the rules; labels made by running copy the stubs.
- Where the run works, it can point at the function directly, so a signature adds nothing there. A signature would matter only for contracts that do not deploy.
- Positives are rare (171 in 85,000 functions) and spread over many shapes, so most shapes have 2 to 5 families. A bound of 80 % needs 14 families without an error.
- Suggested use: **run, then read, then write or widen a rule.** `ac_rule_gaps.jsonl` in the project files (rule-research/signature_v2_exec/)
  lists 241 functions (201 families) that the newest AccessControl rules leave silent; 54 families are read and real, the rest is run-only and needs reading.
  The most frequent shape is a misnamed constructor that gives the caller a fixed balance (33 functions, 30 families).

## Published work
| Work | What it does | Reported |
|---|---|---|
| [Vulpedia](https://arxiv.org/abs/1912.04466) | signatures from manually audited tool hits | 42 signatures, precision 48.2 % overall, 89 % for unchecked calls, 27.7 % for reentrancy |
| [KNighter](https://arxiv.org/abs/2503.09002) | an LLM writes checkers, validated on code before and after a patch | valid checkers for 39 of 61 commits, 32.2 % false alerts |
| [QLCoder](https://arxiv.org/abs/2511.08462) | an LLM writes CodeQL queries from CVEs | 53.4 % of 176 CVEs, precision 0.672 |
| [RuleCleaner](https://arxiv.org/abs/2505.23470) | repairs labelling functions with tens of true labels | |
| [EVOVULN](https://arxiv.org/abs/2607.01742) | evolves rules from 5 + 5 labels | macro precision 66 %, recall 81 % |
| [STAV](https://arxiv.org/abs/2612.12784) | validates access-control findings by running them | precision 89.9 %, recall 83.8 %; running shows that a call works, not that the policy is wrong |
| [PILOT](https://arxiv.org/abs/2308.10523) | learns from positive and unlabelled code | unlabelled does not mean safe |

None of these reports a precision near 98 % for learned signatures.

## Limits
- Seven learning files had the address of a held incident of PR 22; their two rows (weak negatives, never read) were removed before the last training. The test list had none.
- The reading of the 134 families also touched calibration folds, so the calibration figures inside `bank_ac.json` are too good. Only the test counts.
- The first scoring matched rule hits by line number on raw text and missed those in files with Windows line endings. It was fixed before any verdict was final.
- Signatures were not run on the incidents of PR 22.
- Most alerts of the newest rules were judged from the function text alone. Only unclear functions were read with their contract.

Files: `score_ac.py`, `final_ac.py`, `ac_judged_test.py`, `RESULT_AC_2026-12-22.jsonl` (each judged row), `ac_round2.py`, `ac_judged_learn.py`,
`bank_ac.json`, `bank_ur.json`, `score_ur.py`. The scoring scripts expect the intermediate files in the working directory.
