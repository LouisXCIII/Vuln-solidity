# Rules v14 for IntegerOU and DoS (2026-12-22)

Narrow alerts that are decided by running each public function symbolically on the compiler's typed tree (z3). Flag `RULES_V14_INT_DOS`, **off by
default**. This is a filter for a few shapes, not a detector for the two classes. All verdicts below are by AI grading.

## How it decides
1. `symwalk.py` walks every path of an entry function with modifiers, internal calls and libraries inlined, loops run twice. Every value keeps
   its origin: argument, storage, msg.value, caller, time, answer of another contract, hash, or "not understood".
2. A path counts only if z3 finds values with which a **stranger** finishes the whole function: no role, no stored address, no flag, realistic
   storage (amounts below 2^128, ether below 2^90). One condition that is not understood makes the path silent.
3. The shapes are listed at the top of `int_dos.py`.

| Shape | What has to be true |
| --- | --- |
| `INT_V14_BYPASS` | `+`, `*` or a narrowing cast wraps, a later check passes only because of that, and the un-wrapped argument is still stored or paid |
| `INT_V14_UNDERFLOW` | `slot -= v` wraps and is stored; v is not bounded, or only by a slot of another shape (balance checked, allowance not) |
| `INT_V14_LOCK` | an addition wraps the end of the caller's own time lock |
| `DOS_V14_KING` | a payment that must succeed goes to the stored address that the function then replaces with the caller |
| `DOS_V14_PAYLOOP` | one transaction pays several entries of a list that anybody can join; one refusal reverts all |
| `DOS_V14_BALANCE_EQ` | `require(address(this).balance == x)`, x not 0 |
| `DOS_V14_TIMER` | a stranger resets another address's time stamp and so blocks it for more than an hour |

Unbounded loops that only run out of gas are left out on purpose: whether they are DoS or DoSGas is louis's decision.

## Round 1 (rule and protocol frozen in 2d83e4a before the folders were opened)
Protocol: `PREREG.md`. 96 folders (10 to 6f) of the Ethereum sanctuary, 10,835 files with a new candidate function, 10,111 compiled. One alert per
new cluster, all of them graded, each once, by two blind AI graders on different models (Opus and Sonnet), mixed with 119 decoys.

| class | right / graded clusters | one-sided 95 % lower bound |
| --- | --- | --- |
| DoS | 96 / 102 (94.1 %) | 88.7 % |
| IntegerOU | 40 / 62 (64.5 %) | 53.3 % |

| shape | right / graded | | shape | right / graded |
| --- | --- | --- | --- | --- |
| `DOS_V14_PAYLOOP` | 66 / 69 | | `INT_V14_UNDERFLOW` | 21 / 30 |
| `DOS_V14_KING` | 17 / 17 | | `INT_V14_BYPASS` | 19 / 32 |
| `DOS_V14_BALANCE_EQ` | 8 / 10 | | `INT_V14_LOCK` | no alert |
| `DOS_V14_TIMER` | 5 / 6 | | | |

**98 % is not reached for either class, and IntegerOU failed: do not switch these INT shapes on.** The per-shape rows are small and were not a
separate pre-registered question.

- The grading is valid by the kit's rule: SAFE decoys called VULN by Opus 3 / 73 and Sonnet 2 / 73, both on the same one 1 / 73 (upper bound of
  the shared miss rate 6.3 %); no VULN decoy missed (0 / 46). At least 1 of the 4 disputed SAFE decoys is a questionable answer in the key (a
  payment loop over checkpoints that others can grow); nothing was taken out.
- Agreement with the graders on "VULN" does not prove that both name the alerted fault. Reasons are in `RESULT_round1.jsonl`.
- EVM check of the 62 IntegerOU alerts: of 34 where the wrap was seen, 28 were judged right and 6 wrong. A wrap that happens with invented storage
  is not yet a fault, so this check is no substitute for the verdict.
- Recall was not measured. Of five real incidents four are caught (SmartMesh, Poolz, Akutar, Pandora; LW is missed because the solver runs out
  of its limit), but the rule was changed while looking at three of them. In 73 development functions from which one bound check was deleted, the
  rule alerted in 24 of the changed functions (22 confirmed in the EVM).

### Why IntegerOU alerts were wrong
- `totalSupply -= shares` and similar sums: the amount is bounded by the holder's balance, which the solver does not connect to the sum (about half).
- The wrap needs an amount near 2^256, and a later loop or token transfer must then fail.
- A narrowing cast whose value is used consistently afterwards, or is bounded by a supply limit elsewhere.
- One-time initializers that are not a single boolean flag.

## Files
`facts.py` is the file of `rules_v14_ctu_ac` (PR 24). `int_exec.py` runs the alerted operation in the interpreter of `exec_check_v1`. `measure/` holds
the scripts of this round as they were run (paths of the work machine) and the decoys with answers, which no grader may see.
Tests: `SOLC_DIR=~/.solcx python3 -I pick_by_class/rules_v14_int_dos/test_int_dos.py` (needs `z3-solver` and solc 0.5.17, 0.8.28).
The 96 folders are now development data. Overlap with D3 was not checked: no row here may be used for certification or training before that.
