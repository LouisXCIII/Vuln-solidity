# RULE evaluation on the new GOLD (CGT) — verified labels — 2026-12-16

First rule evaluation with VERIFIED NEGATIVES (CGT manually-verified property present=VULN
vs absent=SAFE), excluding SBcurated/SolidiFI. Contract-level (does the rule fire the class
anywhere), 474 contracts stratified (≤40/class/polarity), analyzer = vulnerability_analyzer
(ANALYZER_RULES_V4 + RULES_*_V2 + RULES_V10). `eval_rules_on_cgt.py`.

| class | RULE recall (TP) | RULE FP-rate | RULE precision |
|---|---|---|---|
| IntegerOU | 161/198 = 0.81 | 11/81 = 0.14 | **0.94** |
| Timestamp | 40/40 = 1.00 | 0/1 = 0.00 | 1.00* |
| AccessControl | 25/40 = 0.62 | 49/349 = 0.14 | 0.34 |
| UnusedReturn | 64/74 = 0.86 | 58/292 = 0.20 | 0.52 |
| Reentrancy | 27/79 = 0.34 | 28/274 = 0.10 | 0.49 |
| DoS | 48/110 = 0.44 | 90/249 = 0.36 | 0.35 |
| TOD | 21/125 = 0.17 | 25/174 = 0.14 | 0.46 |

## Reading
- **Rules are low-to-moderate precision even on verified labels.** Only IntegerOU reaches
  high precision (0.94) — and CGT IntegerOU is overwhelmingly pre-0.8 overflow contracts, so
  this does not transfer to modern (≥0.8) code. Timestamp's 1.00 is meaningless: only 1
  verified negative (*).
- AccessControl 0.34 and DoS 0.35 precision with high FP-rate (0.14 / 0.36) — trigger-happy,
  the bottleneck classes are the least precise.
- Reentrancy: misses 2/3 (recall 0.34) AND ~half its firings are false (precision 0.49).
- TOD barely fires on true positives (recall 0.17).
- **No class reaches 98% rule precision** (Timestamp excluded for lack of negatives). This is
  now measured against verified negatives, not the earlier exploit-only proxy — so it is a
  real precision statement, not a lower-bound artifact.

## Consequence
Rules alone cannot hit 98% on any class with real coverage. The learned MODEL must supply
the precision (its signature labels are evaluated on local — checkpoint not in this tree).
The CGT verified negatives are exactly the control set that makes a real precision number
possible; feed them into calibration + the blind holdout.

## Model/signature (owed, local)
Run `../consolidated_v1/model_eval_adapter.py` with the checkpoint on the SAME CGT contracts
to get MODEL recall/FP/precision per class → the rule-vs-model table. Build RULE_TP_MATRIX
from these counts.

## ROOT CAUSE — why no class reaches 98% (grounded in 2 verified false positives)

Both FPs below are CGT contracts manually verified SAFE-for-Reentrancy that VA flagged
Reentrancy, both via `REEN_V10_CALLONLY`:
- `executeTransaction`: `tx.destination.call.value(tx.value)(tx.data)` — a multisig wallet
  call, guarded by confirmations / `msg.sender != address(this)`. Rule fired on the external
  call alone, ignoring the guard.
- `approveAndCall`: `_spender.call(...receiveApproval...)` — the standard ERC20 notify
  callback, no state-after-call hazard. Rule fired on `.call` alone.

Root causes:
1. **Rules match SYNTAX, not the exploit CONDITION.** REEN_V10_CALLONLY fires on any
   external call; true reentrancy also needs state-write-after-call + reachable re-entry +
   missing guard. The rule checks none → fires on guarded/benign calls.
2. **No semantic context** (reachability, guard/CEI, cross-contract, role semantics). The
   bug is a global/semantic property; a local/syntactic matcher both misses real ones
   (recall low) and fires on safe ones (FP high). ACToolBench reports static tools 3–8%
   recall on hard AC for the same reason.
3. **No notion of impact/exploitability.** A firing means "pattern present", not "attacker
   can profit / corrupt state". DoS fires on any loop; TOD on any ordering read.
4. **Statistics make it unavoidable:** ~23 alerts fire per contract, ~1 is the true
   mechanism; and VA confidence is anti-calibrated (HIGH-confidence precision is LOWER), so
   thresholding cannot rescue precision.
5. **IntegerOU 0.94 is the exception** only because in pre-0.8 code the syntax (unchecked
   +/- on a user value) ≈ the bug; on modern ≥0.8 (auto-revert) that pattern no longer means
   a vuln, so even IntegerOU precision would collapse.

Consequence: a syntactic matcher cannot separate a vulnerable instance of pattern X from a
safe instance of pattern X, and most instances are safe → precision caps low. Closing to
98% needs context-aware scoring (the learned model) or deep semantic proof (reachability +
guard + impact via symbolic/fuzz), certified on the blind holdout with CGT verified
negatives as controls.
