# rare_class_v1: real functions for TOD, DoS, CallToUnknown, IntegerOU and DoSGas

**Not approved for training. Every weight is 0.** No person has read these labels: they rest on running the contract plus two blind AI
graders (Opus and Sonnet), so quote them as "by AI grading". Overlap with D3, sealed, val and the current train set is **not checked**;
only `check_local.py` on louis's computer can do that.

`rare_class_v1.jsonl.gz` has 479 functions from 361 deployed contracts. `status` says what a row may be used for:

| Class | Vulnerable, `keep` | Safe, `keep` | Safe, `not_graded` | Other |
| --- | --- | --- | --- | --- |
| DoSGas | 98 (66 contracts) | 68 (53 contracts) | 61 | 12 `hold_v24_test` |
| DoS | 14 (9 contracts) | 0 | 0 | |
| CallToUnknown | 6 (5 contracts) | 18 | 118 | 2 `hold_cgt`, 2 `hold_v24_test` |
| IntegerOU | 15 (15 contracts) | 0 | 0 | 4 `hold_cgt` |
| TOD | 1 | 37 (20 contracts) | 0 | 23 `wait_T2` |

- `keep`: both graders agree with the label. `not_graded`: safe by the run only; the graded part of the same group agreed 69/70 (DoSGas) and 20/20 (CallToUnknown).
- `wait_T2`: the caller sets a minimum, but the deadline is computed in the contract. Safe only if louis picks T2 = A.
- `hold_v24_test`: near copy of, or same contract as, a row reserved to test the model in v2.4 (PR 29). `hold_cgt`: address in `CGT_holdout_anchor_set.jsonl`.
- Rows already in v2.4 for the same class and near copies (4-token Jaccard >= 0.8) are removed. `in_lists` marks addresses known from PR 1's CVE, CGT and split files.

## How each label was obtained

Sources: Ethereum sanctuary @ 015d010 folders 00-9f (194,534 files), BSC sanctuary @ 74cf9ca folders 30-4f (45,258 files), and the
contracts attacked in practice that `christoftorres/Horus` lists for integer overflow. Held incidents (PR 22) were removed by address before download.

| Tier | Evidence |
| --- | --- |
| G1 | Strangers were added in a local EVM until the function no longer fitted in a 30M gas block, and it still worked with more gas |
| G2 | Gas rose with every stranger added, but 30M was not reached within the 30 s run. Weaker: 52 of 68 confirmed by both graders, only those are kept |
| G0 | Gas stayed flat after 45 strangers, and in the text every loop is constant, over a list only the owner grows, or over the caller's own list |
| B1 | One participant that refuses ETH made the function revert for everybody else |
| C1 / C0 | A stranger chose target and calldata of the recorded call / the stranger was refused and the owner got through |
| T0 / T1 | The minimum given by the caller reached the recorded swap / the recorded minimum was 0 |
| H1 | Contract attacked according to Horus. The function was picked by Claude from the code, not from the transactions |

## Blind grading (`ai_verdicts.tsv`)

Two rounds, 296 and 96 items. "Both agree" means both graders gave the expected label.

| Group | Both agree |
| --- | --- |
| DoSGas G1 | 55 of 59 |
| DoSGas G2 | 52 of 68 |
| DoS B1 | 14 of 15 |
| CallToUnknown C1, six picked by reading | 6 of 6 |
| IntegerOU H1 | 21 of 28; six more after the second round showed them the pragma and the callers |
| TOD T0 | 37 of 66; 23 of the rest fail only on the deadline |
| DoSGas safe controls | 69 of 70 |
| DoS safe controls | 12 of 15 |
| CallToUnknown safe / vulnerable controls | 20 of 20 / 10 of 10 |

The kit's official pass rule was not applied: the controls come from the same runs as the rows, and DoSGas has only a **draft** definition
(`definitions_v2`, G1 = A). These figures check the labels of this package. They are not the precision of any rule.

## Known limits

- DoS and DoSGas depend on G1. If louis picks B, the DoSGas rows are DoS as well. At least 6 near copies already carry the DoS label in v2.4.
- Shortcuts, `keep` and `not_graded` rows: code length alone gives AUC 0.53 for DoSGas and 0.56 for CallToUnknown, but `onlyOwner` appears in about
  half of the CallToUnknown safe functions and in none of the vulnerable ones. Mix in other safe rows before training. TOD, DoS and IntegerOU have one side only here.
- CallToUnknown stays rare: 28 more functions let a stranger call anything, but the contracts showed nothing worth taking, so they are left out.
- The CallToUnknown scan skipped the 16 folders reserved for it; an early trial read three files in folder 1e and only counts were seen. The other classes did read those folders.
- Code that needs more than the constructor to start is under-represented: 305 of the first 1,815 candidates had no usable ABI step and 154 did not compile.

## Use

    python3 -I check_local.py --train TRAIN.jsonl.gz --protected VAL.jsonl D3_DIR SEALED.jsonl --exclude exclude.txt --out REPORT.json

`build/` holds the scripts as they ran, with the paths of the cloud machine. `solc` binaries and the downloaded sources are not included.
