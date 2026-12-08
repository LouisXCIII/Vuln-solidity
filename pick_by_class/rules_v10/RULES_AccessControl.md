# RULES v10 — AccessControl (step 1, 2026-12-08)

## Labels
152 positives: ASE'25 73 (hand-labelled access-control set), audit Sherlock 27 + Code4rena 10, pairs_v3 12, CGT 9, FORGE 9, DeFiHackLabs 8,
CVE 4. Audit titles include non-AC findings (e.g. "Reentrancy issue on withdrawToken", "ERC20 return values not checked") = label noise.

## Existing module
acc_v2.py (RULES_ACC_V2): guard = msg.sender/tx.origin condition in the body, modifier body in the file, or trusted name for imported
modifiers; rules ACC_SD, ACC_OWN, ACC_DLG, ACC_MINT, ACC_UPG, ACC_MODNOP, ACC_SET (narrow name list), ACC_INITLIB, ACC_013/015 tx.origin.

## Missed-case analysis (dev, ASE'25)
(1) assets of an address parameter moved/burnt without allowance (burn(address account, ..)); (2) cross-contract entries without caller
authentication (receiveUpPool, "Missing access control on receiveFromBridge"); (3) internal steps left public (swapAndLiquifyStepv1);
(4) unguarded setters whose variable is not in ACC_SET's name list (setSwapPairs with `//onlyOwner` commented out).

## RULES_V10 additions (acc_v2.py, unguarded public non-view functions only, tier C)
ACC_V10_FROM, ACC_V10_SETTER, ACC_V10_CALLBACK, ACC_V10_EXPOSED (definitions in the code comment). Bug found and fixed on the way: the shared
state-variable list (reentrancy_state_variables) only held a few kinds of variables (e.g. {'owner'}); v10 extracts every contract-level
declaration itself (mappings, several per line; '=>' is not an initialiser).

## Results (function level vs human rows)
| | recall dev | recall hold | precision dev | precision hold |
|---|---|---|---|---|
| v9 | 0.09 | 0.27 | 0.41 | 0.50 |
| v10 step 1 | 0.17 | 0.38 | 0.33 | 0.38 |
Per rule TP/FP dev; hold: SETTER 5/4; 3/4. FROM 1/6; 2/8. CALLBACK 1/9; 0/5 (to tighten). EXPOSED 0/0 on real data.
Next: semantic guard analysis (guard on all paths, lock variables, ineffective guards) and the research-agent findings
(RESEARCH_tools_2026-12-08.md: AChecker, Ethainter, SPCon …).

## Step 2 (2026-12-08, research file RESEARCH_tools_2026-12-08.md)
- ACC_V10_ACVAR (AChecker AC-R1 on source): access-control variables mined from the file (compared with msg.sender, or bool mapping read
  as V[msg.sender] in a condition); unguarded public writer fires. Self-enrolment exclusion kept for ACVAR; NOT applied to SETTER (two dev
  TPs are self-registration bugs).
- ACC_V10_OBJ (object-level authorisation, IDOR-like): miss analysis showed 62/83 dev misses are public functions with no guard at all;
  common shape = a resource-naming parameter (…Id, tokenId, account, user, from…) indexes a state decrease / delete / reset / owner change
  or the asset moved out, with no msg.sender comparison. Crediting others (balances[user] += a) does not fire.
| | recall dev | recall hold | precision dev | precision hold |
|---|---|---|---|---|
| v9 | 0.09 | 0.27 | 0.41 | 0.50 |
| v10 step 1 | 0.17 | 0.38 | 0.33 | 0.38 |
| v10 step 2 | 0.21 | 0.44 | 0.35 | 0.33 |
Per rule TP/FP dev; hold: OWN 6/0; 2/0. SETTER 5/4; 3/4. OBJ 4/3; 3/11. ACVAR 4/3; 0/3. FROM 1/6; 2/8. CALLBACK 1/9; 0/5 → demote to anchor.
Remaining misses (dev 77): 11 internal/private functions (label on the callee), 9 functions whose guard exists but is wrong/insufficient
(execute(target,data) with a guard, withdraw with whenNotPaused only), the rest diverse business-logic authorisation (who may settle,
claim a refund, assert governance approval) — needs per-protocol semantics.
