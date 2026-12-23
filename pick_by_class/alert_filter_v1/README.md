# alert_filter_v1: drop the rule alerts that do not show their consequence when run (2026-12-23)

Off by default; nothing imports it. The filter runs code and uses no language model. **Every verdict below is by AI graders (Opus and Sonnet), not by people. 98 % is not shown.**

| file | what it does |
|---|---|
| `alert_filter.py` | which check belongs to which rule shape; keep or drop |
| `flow_exec.py` | checks for Timestamp, TOD and DoS, and a second chance for AccessControl and CallToUnknown: two runs of the function are compared in a small interpreter |
| `test_flow_exec.py` | 22 small contracts |
| `PREREG.md`, `PREREG_v2.md` | protocols of version 1 (2c12475) and version 2 (5736693), each committed before its contracts were scanned |
| `RESULT_*.jsonl` | verdicts, no source; `RESULT_v2_*` belong to the current code, the others to commit 2d751fc |
| `measure/` | scripts as run (paths of the cloud machine) |

AccessControl and CallToUnknown use `exec_confirm.py` of PR 24, unchanged, then (version 2) the checks of `flow_exec.py`.

## Two versions
**Version 1** (commit 2d751fc) is the measured one; the sections after this one describe it. **Version 2** is the code in this folder now. It was changed while looking at data that is already graded,
so the table of old against new further below holds **development figures**. The measurement on new contracts comes first.

### Version 2 on new contracts (protocol `PREREG_v2.md`, committed as 5736693 before the scan; verdicts of the filter committed as f5f80df before the grading)
25,781 unopened Polygon files, 24,778 compiled, 721 new clusters. Two groups, so the result stands whichever way louis decides T1:

| | kept / dropped | kept, right | dropped, right | right without filter | right alerts lost |
|---|---|---|---|---|---|
| **slippage** | 326 / 126 | **98 / 100** (lower bound 93.8 %) | 27 / 30 | 95.8 % | 26 % |
| **rest** (AccessControl, CallToUnknown, Timestamp, HASH_PRIZE) | 212 / 57 | **98 / 100** (93.8 %) | 25 / 30 | 94.9 % | 19 % |
| pooled, weighted | 538 / 183 | **98.0 %** | | 95.5 % | 23 % |

- **98 % is plausible in both groups and shown in neither.** Each had 2 wrong in the first 100; the protocol allowed 1, so the second stage was not graded. Both groups were large enough to pass
  (326 of 236 and 212 of 149 needed); size was not the obstacle.
- Fisher, one-sided, kept against dropped: slippage p = 0.08, rest p = 0.0073, both together p = 0.0012 (the last one was not in the protocol). The filter does raise the share of right alerts, by about 2.5 points.
- Per class among kept: AccessControl 66 / 68, CallToUnknown 4 / 4, Timestamp 28 / 28, TOD 98 / 100 (all slippage). HASH_PRIZE: none kept.
- The four wrong ones: `QuickSwapVault.push` (the caller may give minimums, the filter calls it without), `TridentRouter.sweepNativeToken` (open by design), `InspexSimulator.setX` (the value has no
  meaning), `Contract.transfer` (only an insider reaches the swap; graders split). Three of four are about intent, which a run cannot see, so more work on the interpreter would not remove them.
- Grading: Opus and Sonnet each 0 of 77 SAFE and 0 of 42 VULN decoys wrong; they agree on 256 of 260 alerts. The kit refused 94 decoys for 260 alerts (30 % rule), so 25 more were drawn from the same
  pool by the same script; that is the only departure from the protocol. A perfect score on reused decoys also means that they are easy.
- These 25,781 files are development data from now on for these four classes.

### Development figures, version 1 against version 2
All graded alerts of the four classes (Timestamp and TOD earlier rounds, AccessControl and CallToUnknown rounds 7 to 10; CALLBACK_START left out because the rules keep it silent):

| | right alerts kept | right alerts lost | right / all kept |
|---|---|---|---|
| TOD, slippage shapes | 126 -> 192 of 249 | 49 % -> 23 % | 126 / 127 -> 192 / 196 |
| TOD, HASH_PRIZE | 5 -> 7 of 13 | 62 % -> 46 % | 5 / 5 -> 7 / 7 |
| Timestamp | 311 -> 367 of 567 | 45 % -> 35 % | 311 / 314 -> 367 / 370 |
| AccessControl | 373 -> 534 of 615 | 39 % -> 13 % | 373 / 380 -> 534 / 547 |
| CallToUnknown | 37 -> 74 of 80 | 54 % -> 7 % | 37 / 37 -> 74 / 74 |
| **all, with slippage** | **852 -> 1,174 of 1,524** | **44 % -> 23 %** | 852 / 863 -> 1,174 / 1,194 (98.3 %) |
| **all, without slippage** | **726 -> 982 of 1,275** | **43 % -> 23 %** | 726 / 736 -> 982 / 998 (98.4 %) |

Without any filter the same alerts are 1,524 / 1,598 = 95.4 % right with slippage, 1,275 / 1,331 = 95.8 % without.

- **Real attacks: 18 of 20 kept, 14 before.** Still lost: MoonHacker (callback), Sushi Badger. One of the 18, Pledge, counts only because a role holder may now trigger the trade.
- The 130 graded Polygon alerts: of the 98 right ones that version 1 kept, version 2 keeps 92; of the 28 right ones that it dropped, 15 come back. Weighted by the size of both parts, about 26 % of the
  right alerts are lost instead of 49 %, and about 97 % of the kept ones are right. That precision rests on one wrong alert among 30, and two faults were repaired after looking at these alerts. By part:
  slippage 62 of 68 and 10 of 19, the rest 30 of 30 and 5 of 9. Of the 4 wrong ones it keeps 2: `Contract.transfer` as before and `OvercollatMigrationRouter`, new.
- **The price of version 2 is some precision:** more wrong alerts pass (11 -> 20). AccessControl falls from 98.2 % to 97.6 %.

What changed: 12 new effect checks for AccessControl and CallToUnknown; trading venues are recognised from the interfaces in the source (Curve and others), not only Uniswap V2 / V3; a role holder may trigger the
trade in every slippage shape, since the loss comes from others in the block; a draw counts also when the first run loses; the router refuses a path with fewer than two entries or an element nobody ever set;
tokens return true and remember approvals; the search tries untaken branches first, leaves argument offsets alone and tries lists of 1 to 3 elements; 1,600 runs instead of 800; the optimizer, and viaIR if needed.

Still lost: Timestamp functions behind long chains of conditions (the call never ends); flash-loan callbacks with encoded data; shapes without a check (SELF_MINT, OWNER_CLEAR, ROLE_MAP). The wrong ones that pass
are mostly facts outside the contract (a caller that checks the result) or intent (burning expired tokens). A few alerts take over 100 seconds and count as dropped.

## Version 1 on new contracts (Polygon folders b0 to ff, 8,000 files, 7,672 compiled)
1,024 alerts in 387 new clusters. The filter keeps 193 and drops 194. First 100 kept and first 30 dropped in a random order, graded blind with 94 decoys:

| | right / graded | one-sided 95 % lower bound |
|---|---|---|
| **kept** | **98 / 100** | 93.8 % |
| dropped | 28 / 30 | 80.5 % |
| kept, TOD | 68 / 70 | 91.3 % |
| kept, AccessControl / CallToUnknown / Timestamp | 20 / 20, 3 / 3, 7 / 7 | each too small to judge |

- By the protocol: **98 % is plausible, not shown.** Two wrong ones, so the second hundred was not graded.
- **The gain is not proven.** Without the filter the same alerts would be about 95.7 % right (both parts weighted). Kept against dropped, 98 / 100 to 28 / 30, can be chance (Fisher, one-sided, p = 0.23).
- **The price is high:** about 181 of 370 right alerts are dropped, 49 %.
- Decoys: Opus 0 of 62 SAFE called VULN and 0 of 32 VULN missed; Sonnet 2 and 0. None fooled both (upper bound 4.7 %). They are reused from three earlier kits, so mostly not harder than before.
- 70 of the 100 are TOD, nearly all slippage. If louis decides that slippage is not TOD (T1), this sample says little: 30 / 30 is left.
- The two wrong ones: `BuyKLIMA` (the swap path ends in address 0, a real router reverts, the stand-in did not) and `Contract.transfer` (graders split: only an insider can reach the swap).

## Version 1 on real attacks
76 development incidents of PR 22 in these four classes; the rules alert in the attacked function of 20. **The filter keeps 14 of the 20.** The rules were partly written from these incidents, so
the 20 is not recall; the 14 of 20 shows what the filter costs on bugs whose truth does not come from an AI verdict but from an attack (which function was attacked was read by Claude).
Lost: Num, HPAY, USDTStakingContract28, Pledge, MoonHacker (no check), Sushi Badger. Held incidents were not opened.

## Version 1 on development data (the TOD and Timestamp checks were tuned on it)
| | kept: right / all | right alerts lost |
|---|---|---|
| AccessControl + CallToUnknown, rounds 7 to 10 | 410 / 417 | 299 of 709 |
| TOD | 131 / 132 | 131 of 262 |
| Timestamp | 311 / 314 | 256 of 567 |

No use for IntegerOU (43 / 50 right among the confirmed) and Reentrancy (133 / 138, as without it); DoS too few.

## What this cannot show
- Two AI graders can share a mistake. The run is evidence of another kind, but storage and the answers of other contracts are invented: a state may never occur on chain.
- Whether a public function is meant to be public, or a test contract matters, cannot be seen by running it.
- A person reading 100 of the confirmed alerts is the only check here that does not lean on AI: no error in 100 would give 97 %, in 149 98 %.

## Notes and known faults of version 1
- 36,249 of 44,928 listed files were on disk when the list was made (the rest failed to download); 33,935 after equal texts; the first 8,000 of the random order were used.
- The wrapper `measure/filt.py` picked a wrong compiler version for some files; found and fixed on the incident data before any new alert was filtered.
- Timestamp: a draw is missed when the first run happens to lose (see the test). `exec_confirm.py` compiles without the optimizer, so "stack too deep" contracts are dropped. Fixing either
  would lose fewer right alerts. A stand-in router that refuses address 0 would remove `BuyKLIMA`. All three are done in version 2.
- The 8,000 files are development data from now on for all four classes. Overlap with Zellic D3 was not checked: do not train or certify with these rows.
