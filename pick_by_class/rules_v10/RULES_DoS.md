# RULES v10 — DoS (step 1, 2026-12-08)

## Labels behind the measurement
389 DoS/DoSGas positives: audit Sherlock 193 + Code4rena 71 (DoS), pairs_v3 43, CGT 33 (+14 DoSGas), FORGE 22, CVE 1.
Mechanism of the 264 audit DoS rows by the frozen OWASP text rules R1–R10 on issue titles (pick_by_class/relabel_dos_v1/, sha 19da7450):
DoS_classic 13, DoS_logic_revert 180 (a logic bug makes a call revert), not_DoS_by_title 71 (no denial-of-service wording; e.g. signature
malleability, liquidation pricing). Relabel is a PROPOSAL pending a human blind check; nothing in the trainset changed.

## Existing module
dos_v2.py (RULES_DOS_V2) already implements the classic mechanisms: D1 revert-on-fail call in a loop over a user-growable array, D2 loop
bound by user-growable storage, D3 king-of-the-hill (revert-on-fail payment to an address the caller set), G126/G2/GFB/G1 gas classes and
negatives N1–N4 (pull payment, constant bound, pagination, view). D3 was strict: receiver had to be assigned literally from msg.sender, and
owner/fee/dev/wallet names were excluded.

## RULES_V10 additions (dos_v2.py, flag default off)
Push payments that revert on failure (transfer, require(send/call), if(!send) throw/revert, require(ok) after call), outside loops, to a
receiver other than the caller. Caller-only receivers (msg.sender, tx.origin, this, locals from msg.sender, mapping reads keyed by
msg.sender) and caller-chosen parameters are DOS_SELF and never fire. Local aliases of storage are resolved (address old = ownerOf[id]).
- DOS_V10_PUSH_USER: receiver storage (or element) is set from msg.sender, directly or through a local, by an open function → label candidate
- DOS_V10_PUSH_ADMIN: owner/admin/fee/dev/treasury/organizer-like name or privileged function → anchor
- DOS_V10_PUSH_OTHER: other non-caller receivers → anchor
- DOS_V10_TOKEN_RCV: ERC20 transfer/safeTransfer to a non-caller receiver in an open state-changing function (blacklist/pause DoS) → anchor

## Results (function level vs human rows)
| | recall dev | recall hold | precision dev | precision hold |
|---|---|---|---|---|
| v9 (dos_v2, all DoS pids) | 0.07 | 0.13 | 0.13 | 0.20 |
| v10 | 0.22 | 0.26 | 0.11 | 0.11 |
Per rule TP/FP dev; hold: PUSH_OTHER 23/182; 10/162. PUSH_ADMIN 18/140; 12/86. TOKEN_RCV 4/37; 1/33. PUSH_USER 2/3; 0/5. D3 1/3; 3/1.
Recall by label source (DoS class): CGT 15/33 → 26/33; pairs_v3 4/41 → 10/41; audit DoS_logic_revert 8/179 → 29/179;
audit DoS_classic 0/13 → 1/13; not_DoS_by_title 5/71 → 17/71.
Conclusion: classic DoS (CGT) is well covered (0.79). The push rules are anchors (precision ≈ 0.1, same situation as CEI for reentrancy).
Audit "DoS" is mostly logic-revert and mislabelled findings, which a static mechanism rule should not and does not detect; label cleanup
(human-checked) is the lever there, not more rules.
