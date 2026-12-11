# Rule errors: what fires wrongly, why, and the fix (2026-12-09)

Sources: error ledgers `ledger/<tag>[_clean]/` (dev split), blind audits v1–v3 by independent agents (code + SWC definition only),
relabel audits `relabel_{tod,dos,time,ac,int}_v1`, tool runs (Slither, Semgrep, Wake, Securify2, 4naly3er, Aderyn).
Detail and numbers per round: `LEDGER_NOTES.md`.

## 1. Rules that fired wrongly, and why

| Rule | Class | Dev TP/FP | Root cause | Theory / evidence | Fix |
|---|---|---|---|---|---|
| SEM_INT | IntegerOU | 9/720 | any arithmetic without SafeMath, incl. ≥0.8 checked, `>>`, `/` | Osiris, SWC-101: needs wrap + attacker operand + sensitive sink | dropped |
| INT_009 / INT_003 / INT_002 | IntegerOU | 7/102, 5/50, 2/35 | unguarded-looking `-=` that a require/while already bounds; harmless casts | blind audit v2: 0.07 | dropped; INT_V10_UNGUARDED_SUB (guard search) |
| CTU_002 | CallToUnknown | 1/377 | any typed-interface call with an ignored return (CWE-252, not CTU) | strict CTU: attacker controls target/calldata | dropped |
| CTU_010 / CTU_006 / CTU_007 | CallToUnknown | 0/31, 0/20, 1/14 | every `call{value}` / `payable(x).call` / call without extcodesize | same | anchor only |
| TIME_001 / 003 / 012 / 004 / 007 / 011 | Timestamp | 88/334, 17/270, 0/34, … | any use of the timestamp / any deadline comparison | SWC-116/120: entropy, ==, ≤15-min window only; blind audit v1 0/30 | dropped; TIME_V10_ENTROPY / EQ / SHORTWIN |
| TIME_V10_ENTROPY v1 | Timestamp | 9/17 | hash used as an ID/nonce; `ts % INTERVAL` epoch alignment | SWC-120: value must decide an outcome | outcome-aware v2 → 8/5; blind audit 0.90 |
| TIME_V10_EQ v1 | Timestamp | 2/3 | `last == block.timestamp` cache guard | — | skip last/updated/accrual names |
| RET_001 / RET_002 | UnusedReturn | 18/116, 12/172 | safeTransfer*, ERC721 transferFrom (void), void calls, approve | blind audit v1: 0.40 / 0.13 | dropped; RET_V10_ERC20 (raw ERC20/send + accounting) → blind audit 0.94 |
| DOS_V10_PUSH_OTHER / ADMIN | DoS | 26/195, 18/138 | balanceOf reads, approvals, admin/keeper-only loops | blind audit v1: 0.06 / 0.08 | dropped; DOS_V10_PUSH_REVERT (open push + reverting send in a loop) |
| DOS_V10_APPROVE_NONZERO | DoS | 5/48 | most tokens accept a non-zero → non-zero approve | — | dropped |
| GAS_002 / GAS_006 / GAS_005 / DOS_003 / DOS_005 | DoSGas / DoS | 1/173, 6/132, 2/33, 6/76, 1/13 | code smells: any loop over `.length`, any write in a loop, any while, any call in a loop | SWC-128/113 need an attacker-growable bound or an attacker recipient | anchor only |
| REEN_V10_R1 (typed) | Reentrancy | 14/113 | calls to trusted protocols (Lido, Convex, Aura) and in nonReentrant functions | blind audit v1: 0.36; target trust is not decidable from one file | lock-name filter; typed = anchor only; label = call/hook untrusted direct |
| REEN_V10_*_ADM / _CONST / CALLONLY / BENIGN / BALDELTA | Reentrancy | 1/35, 0/20, 3/38, 5/37, 1/19 | admin/constant targets, no state hazard | Sailfish: needs a hazard | anchor only |
| TOD_DEFI_CALLEE / SPOT / 4626 / NOBOUND / NODEADLINE | TOD | 0/35, 1/26, 0/12, 8/42, 3/38 | the sink sits in a callee or is protocol-internal; a deadline only matters with a stale-tx path | Sailfish/Nyx, SWC-114 | anchor only |
| ACC_V10_* (8 rules) | AccessControl | blind audit v3 random hits: 0.05–0.25 | thin `super` overrides, auth in the body, initializers, library storage fns, **permissionless-by-design** functions | intent is not in the code (AChecker/Ethainter need role inference) | shared acc_false_positive filter (0.16 → 0.24); anchor only |

## 1b. External tools on the same files (clean labels, dev; each on the files it can compile)

| Tool | Coverage | Best detector per class (TP/FP, precision) | Verdict |
|---|---|---|---|
| Slither 0.11.6 | 1,158/3,901 | controlled-delegatecall 4/0, unchecked-send 17/4 (0.81), weak-prng 11/7 (0.61), reentrancy-eth 7/14 (0.33) | the first three go to the label tier |
| Wake 5.0 | 3,118 files (20/21 batches) | unchecked-return-value 12/62 (0.16), unsafe-erc20-call 12/51 (0.19), reentrancy 8/117 (0.06), tx-origin 0/7 | not better than v10 anywhere |
| Semgrep (Decurity, 42 security rules) | all | near-zero recall | incident-specific patterns |
| Securify2 (built from source) | 5/108 (solc 0.5.12 only) | too few files | used for its Datalog theory |
| 4naly3er | 730/1,007 self-contained files | Unsafe ERC20 12/43 (0.22), unchecked transfer 6/18 (0.25), approve-nonzero 1/19 | contest bot: recall-oriented |
| Aderyn 0.6.8 (built from source) | 868/1,007 | unchecked-return 16/69 (0.19), unsafe-erc20 15/53 (0.22), costly-loop 9/43 (0.17), reentrancy-state-change 4/75 (0.05) | contest bot: recall-oriented |

No external tool beats v10 on any class; RET_V10_ERC20 (0.56 on labels, 0.94 blind audit) beats every unchecked-return detector.

## 2. Label errors found (independent blind relabel of every positive)

| Class | Valid positives | Main confusion |
|---|---|---|
| TOD | 109/244 (45%) | the label travels with the audit report, not the finding (logic, access control, unchecked return filed as TOD) |
| AccessControl | 65/152 (43%) | logic/accounting, DoS and "initializer should be onlyInitializing" filed as AC; one finding copied to sibling functions |
| IntegerOU | 92/403 (23%) | owner-only mint, Ponzi `enter()` on capped msg.value, already-guarded subtractions, ≥0.8 checked arithmetic |
| Timestamp | 15/291 (5%) | deadlines (145) and block.number / blockhash code with no timestamp (129) |
| DoS | 193/264 DoS (13 classic + 180 logic revert) | 71 not DoS |
| Negatives | — | 30/33 RET_V10_ERC20 and 4/5 TIME_V10_ENTROPY hits on hard negatives are real bugs |

## 3. Two-tier policy

- **Label tier** (precision shown by a blind audit or by clean labels): RET_V10_ERC20, EXC_007, TIME_V10_ENTROPY/EQ/SHORTWIN,
  INT_011, INT_V10_*, DOS_V10_PUSH_REVERT, DOS_V10_STRICT_BAL, REEN_V10_R1/R2/R3 @call/@hook untrusted direct, TOD_DEFI_ZERO /
  TOD_DEFI_DEADLINE / TOD_V10_*, CTU_001–005; Slither controlled-delegatecall, unchecked-send, weak-prng.
- **Anchor tier**: everything else that fires. It tells the model where to look and never makes a label.
- **No rule label**: AccessControl, logic-revert DoS, parameter-change TOD → verified relabel rows + model + human review.

Label-tier results on clean labels (dev / hold): IntegerOU R 0.77/0.71 P 0.79/0.48; Timestamp R 0.80/0.60 P 0.62/0.38;
UnusedReturn R 0.54/0.51 P 0.55/0.50 (blind-audit precision 0.94); CallToUnknown R 0.71/0.67; Reentrancy R 0.09 P 0.57;
TOD R 0.23/0.09 P 0.21/0.17; DoS R 0.01. Label-based precision understates rules whose negatives contain real bugs.
Hold was looked at once here (2026-12-09); no rule is tuned on hold from now on.

## 4. Still to research

1. Reentrancy state hazard (Sailfish): the variable written after the call is read by another public, unlocked function → lifts typed calls.
2. TOD parameter-change front-running (Securify2 idea: a user-facing amount/price/fee depends on storage another tx can write, no user bound).
3. Integer: `length - 1` on an empty array, `uint i >= 0` loops, unsafe downcasts in ≥0.8, the inverted-check family.
4. Remove the contaminated negatives (rule hits the audit confirmed) from the negative pool and re-measure.
5. Human check of ~30 audited items for agent-vs-human agreement; then freeze rules v10.0.
