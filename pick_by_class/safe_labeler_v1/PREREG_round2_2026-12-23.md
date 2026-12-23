# safe_labeler_v2: SAFE functions for Reentrancy, IntegerOU and DoS (written before any code of it was run)

Asked on 2026-12-23. The session on louis's machine measured the old weak rules on graded items (not a random sample): Reentrancy 5 % right,
IntegerOU 10 %, DoS 14 %. Use of the labels, only after louis approves them: hard negatives, and a check that removes wrong weak positives.

## What round 1 taught
UncheckedCall and UnusedReturn passed 100/100, TOD failed 72/79. The difference: in the first two every place where the class can occur can be listed and
judged one by one. In TOD a second, unlisted way (a price read on-chain, a fee) made the function vulnerable although the listed place was safe.
So a class is labelled only by listing every place. Anything not understood makes the function silent.

## Labeller: one condition per place, no learning
There is no experiment that shows SAFE for these classes (a run that shows no fault proves nothing), so nothing is trained. The typed AST of the function, its
modifiers and all internal functions it reaches is read once per contract that inherits it.
- **Reentrancy.** Population: public or external functions that change state and contain an external call or a payment. Every call that can hand over control must be one of:
  (a) `transfer` / `send` (2,300 gas); (b) a call to a contract held in a state variable that only the constructor or a function that compares msg.sender can set, or a constant (A23);
  (c) no state is written, and no balance is read, after it; (d) made under a lock that is checked and set before the body and released after it, and no unlocked function
  touches the state written after the call.
- **IntegerOU.** Population: functions compiled below 0.8 with arithmetic on a value that the caller supplies. Every `+ - * ** <<`, compound form and narrowing cast must be: inside a helper whose body
  is a proven check (SafeMath shapes), on constants, a loop counter bounded by its loop, a step by a literal on a full-width counter, or directly guarded by an earlier check of the same operands
  that are not written in between. Functions of 0.8 and later are counted apart and not graded, because the version alone would give the label away.
- **DoS.** Population: functions that pay ether. No loop unless its bound is a literal or a constant, every payment goes to msg.sender, no comparison of the contract's own balance, no other call to
  a contract that is not fixed. Expected to be the weakest: "a revert that an attacker can cause" is not a list of places, as in TOD.

## Data and protocol
- Development: Ethereum sanctuary folders 00 to 1f. Graders may be used on development functions, at most two rounds per class, to find faults. These rounds are not results.
- Refutation on development and test: `reen_exec.py` (PR 21) for Reentrancy, `int_exec.py` (PR 26) for IntegerOU. A label that an experiment refutes counts as wrong unless reading shows that the state cannot occur.
- Test: sanctuary-bsc @ 74cf9ca, folders 30 to 4f, not opened by this or any rule thread. Held incidents of PR 22 removed by address. A family (Jaccard >= 0.5) that occurs in development is removed.
- Frozen by a commit before the test folders are read.
- Sample per class: 100 functions, one per new family, seed 20261225, plus 30 decoys whose answer is VULN: alerts of PR 21 and PR 26 that both graders called VULN and, where a run exists, the run confirmed.
- **Pass: at most 1 of 100 not right**; 59 to 99 functions: none; fewer than 59: cannot pass. Right = both graders (Opus, Sonnet, blind) say SAFE. Void below 85 % of decoys called VULN by both. One test round only.
- Also reported: how many hits of the old weak rules on the test files get the label SAFE. That is the cull rate, and it is not a measure of the rule's precision.

If a class fails, it gives no labels. The mark is not loosened.

## Before the test (development is closed, no test file has been read)
- Development: two rounds with one AI grader each on 60 functions per class. Not called SAFE: 2 of 180 (Opus), then 1 of 180 (Sonnet). Repaired: ether paid to the caller without any record; credits to a
  table that others can raise without paying in.
- Known bugs: of the 174 functions of PR 21 and PR 26 that both graders called VULN and that are judged here, two were labelled SAFE at first. One was a fault (a struct built by the caller was taken for one in storage), the
  other is another function of the same name. Real attacks (dev rows of PR 22 only, held rows not opened): one was labelled SAFE, NFT Trader (a locked function reads after the call what an
  unlocked function can change). Both repaired; every known bug that compiles here is now silent. These sets are development data.
- Test files: 24,000 files of the BSC folders, drawn with seed 20261225, because the whole is 45,262 files. If DoS gives fewer than 100 new families, the rest of the folders is run for DoS only.
- Decoys are the PR 21 / PR 26 functions above (Ethereum), so graders could tell them by chain style, though nothing in the kit says so.
