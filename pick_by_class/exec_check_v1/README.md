# exec_check_v1: confirm an alert by running the contract (2026-12-22)

First class pattern: the ERC20 approve race, which definition A11 counts as TOD. Nothing here is wired into the analyzer, and
`rules_v12/` is unchanged.

| file | what it does |
|---|---|
| `approve_race_v13.py` | text rule; alerts only if `approve` overwrites the allowance and never reads the current one |
| `approve_race_exec.py` | compiles the file and runs `approve(S, 5)`, `approve(S, 7)` in a local EVM; says RACE, GUARDED, OTHER or INCONCLUSIVE |
| `test_approve_race_v13.py` | 8 hand-written tokens, checked by the rule and by the EVM |
| `RESULT_fresh_2026-12-22.jsonl` | every alert of the fresh sample (file, line, verdicts; no source) |

## Why
`TOD_V12_APPROVE_RACE` knows one spelling of the guard (`value == 0 || allowance == 0`). It also alerts on
`if (value != 0 && allowance != 0) revert()`, on `require(allowance == 0)` and on approve functions that add.

## Result
Precision = RACE / (RACE + GUARDED + OTHER), judged by the EVM. Alerts that do not compile or are INCONCLUSIVE are not in it.

| sample | v12 | v13 |
|---|---|---|
| SmartBugs-wild, 2018 code, unique functions (**development**: v13 was written after seeing it) | 587 / 675 = 87.0 % | 459 / 460 |
| 14 random folders of smart-contract-sanctuary-ethereum, 18,814 files, unique functions not seen before (**fresh**, rule committed first in 6097772) | 96 / 98 = 98.0 % | 105 / 107 = 98.1 % |
| same folders, 3,000 random alerts with copies kept | 2,284 / 2,313 = 98.7 % | 2,324 / 2,329 = 99.8 % |

- On modern unique functions v13 is **not** measurably better than v12. The gain is on old code.
- The one-sided 95 % lower bound for v13 on the fresh sample is 94.2 % over 107 functions, and those are only 41 near-duplicate clusters
  (4-gram Jaccard >= 0.5). A 98 % claim needs 149 independent alerts with no error. **This is not a 98 % certificate.**
- Both remaining v13 errors are a parent `approve` that a child contract overrides with a guard.
- Of the 170 fresh v13 alerts the EVM confirmed 105; 43 did not compile (mostly missing imports), 20 were inconclusive, 2 were wrong.
- 7,930 of the 18,814 files (42 %) carry a v13 alert, because the standard OpenZeppelin `approve` has the race.

## Limits
- Empty storage, no constructor. A guard that is switched on later by an admin is not seen.
- The property is A11's wording. It says nothing about money lost.
- The public folders may overlap Zellic D3 (the H1 holdout). Drop overlapping functions before using any row for training.
  `fn_sha256` hashes the whitespace-free function text; it is not `build_pick_v1.exact_hash`.

## Run
```
pip install pyrevm packaging "eth-hash[pycryptodome]"
python3 test_approve_race_v13.py --solc-dir DIR        # DIR holds solc binaries named 0.4.24, 0.8.28, ...
python3 -I approve_race_exec.py ALERTS.json OUT.json --solc-dir DIR
```
Sources: smartbugs/smartbugs-wild and tintinweb/smart-contract-sanctuary-ethereum @ 015d010, folders
17 18 26 30 37 63 7b 7f 85 86 8c a5 da ed of `contracts/mainnet` (random.Random(20261222)).

# UnusedReturn: run each call twice (2026-12-22)

`unused_return_exec.py` runs the function around each call site once with the call succeeding and once with it failing (ERC20 returns
false and moves nothing; `.call` / `.send` returns false), with everything else equal, and compares the two. A third run returns false
although the money moved, which tells whether anything reads the bool. `forced_evm.py` is the small interpreter behind it: it can take
the other side of a branch to get past `onlyOwner`, a closed sale, and so on, and it counts how often it did.

Rule tested: `rules_v13/ur_typed.py` as merged from PR 12 (0a1b009). The check was committed (43c9699) before the sample below was run.
Developed on folders 17, 18 and SmartBugs-wild; sample = the other 12 folders of the sanctuary list above, 12,553 files with a candidate call.
7,448 files compiled; most others import files that are not there. Functions are de-duplicated. `RESULT_unused_return_2026-12-22.jsonl` has every site.

| v13 alerts (unique) | sites |
|---|---|
| failure leaves no trace (IGNORED) | 1,588 |
| nothing reads the bool, but a later balance differs (DIFFERS) | 59 |
| nothing reads the bool, but the transaction reverts later (HANDLED) | 3 |
| the bool is read (rule plainly wrong) | **0** |
| not decided (INCONCLUSIVE 159, CONSTRUCTOR 1) | 160 |

- The 62 DIFFERS / HANDLED alerts were read one by one (by Claude, not by a person): 2 are wrong under "calls whose failure reverts
  anyway", both `deposit` functions that compare balances through a helper (`balance()`, `_balance()`), which v13 does not follow. The rest
  differ only because the money is still there, or because the run gave two tokens the same address.
- So 1,648 of 1,650 decided alerts are right as a statement about the function alone (see the gap described further down), in 959 near-duplicate clusters (957 right; one-sided 95 % lower
  bound 99.3 %).
- Only 293 of the 1,650 were reached without forcing a branch.
- v13 alerts on 87 functions that v12 misses, all confirmed. v12 alerts on 12 functions where every bool is read.
- Missed by v13, bool unread: a call inside `c ? a : b`, `x && token.transfer()`, `(token.transfer());`, `try`, `if (a.send(v)) {}`,
  `(, r) = a.call()`. The before/after balance exemption silences 32 sites with an unread bool, and only 7 of them revert.
- `transfer` declared **without** a return value (open question, not counted above): 235 sites; 207 leave no trace, 9 revert, 6 differ, 13
  undecided. 5 or more read the result in assembly (Compound's `doTransferIn`), so a rule for this case must look for `returndatasize`.
  At run time a token that returns false is ignored in exactly the same way whether or not the interface declares the bool.

## Rule v13 as changed in PR 16 (6488085), same check (2026-12-22)
| | same 7,448 files | 10 folders nobody had read (6,242 files compiled) |
|---|---|---|
| alerts (unique) | 1,838 | 904 |
| IGNORED / DIFFERS / HANDLED | 1,592 / 76 / 6 | 771 / 37 / 3 |
| not decided | 164 | 93 |
| the bool is read | 0 | 0 |
| wrong when read by Claude (failure reverts or is caught) | 4, all new alerts | 2, and 2 more depend on an old balance |

- Against 0a1b009 on the same files: 2 alerts lost, both the known wrong ones; 30 gained. The wrong new ones are `DELTA_Limited_Staking` 619, 621
  and 633 (`require(balanceOf(..) == expected)` after the transfer), and `E4Lava` 567 (credit only when the balance reached 0).
- Unseen folders: `UFT_Governance` 358 subtracts balances through a custom `sub256(..)`; `503b9580..` 486 is a `.call{value: msg.value}` followed by
  `require(address(this).balance == 0)`. `SmartSwapV2` 1440 and 1498 check `balanceOf(this) >= amount` afterwards, which catches the failure only
  if the contract held no tokens before. `RESULT_unused_return_pr16_unseen_2026-12-22.jsonl` has every site.
- These 10 folders have now been read, so they are development data from here on.

## Rule v13 after the balance-test fix (59bbc6c), same check (2026-12-22)
| | same 7,448 files | last 10 folders | 10 more unread folders (10,405 files, 6,323 compiled) |
|---|---|---|---|
| alerts (unique) | 1,831 | 900 | 915 |
| IGNORED / DIFFERS / HANDLED | 1,591 / 73 / 4 | 768 / 36 / 3 | 780 / 36 / 1 |
| not decided | 163 | 93 | 98 |
| the bool is read | 0 | 0 | 1 |

- Second unseen sample (05 19 27 42 57 83 ba c3 cb f0): 817 decided alerts in 516 near-duplicate clusters, 184 reached without forcing. One is
  wrong when read by Claude: `ERC20_Asset_Pool` 248 reads the result in assembly (`returndatasize()`, `returndatacopy`) and then requires it. The run
  also marks `ConvertPortal` 366 as read; the source does not read it, the run returned too short an array. `FCORE` 2616 is borderline: a
  failed transfer probably makes the Uniswap `mint` that follows revert.
- Correctly dropped: `DELTA_Limited_Staking` 619, 621, 633, `E4Lava` 567, `UFT_Governance` 358, `503b9580..` 486.
- Dropped although the failure goes unnoticed (real cases now missed): `USDCReceiver` 727 and `xlCHI` 1623 (`require(address(this).balance >=
  balanceBefore - amount)` is also true when nothing was sent), `FLOKITAMAInu` 687 (`balance - initial > 0` with the first read before a
  swap), `DELTA_Limited_Staking` 606 (the balance is read again after the call and later amounts follow from it, so `== expected` still holds).
- Dropped, open: `SmartSwapV2` 1440, 1498 and `BatonFarm` 3480 test a lower bound on the receiver's balance, which tokens already there can meet.
- Missed before and after: `MarshelleInu` 2241 and 2265 (`success` is read, but only after another call has overwritten it), `VRFCoordinator` 1086
  (`(success);`). `RESULT_unused_return_59bbc6c_unseen2_2026-12-22.jsonl` has every site of the second sample. It is development data now.

## Rule v13 at 0ab89a1 (PR 20), same check (2026-12-22)
- All files read so far, against 59bbc6c: 1 alert lost (`ERC20_Asset_Pool` 248, correct) and 9 gained. Six gained ones are real: `DELTA_Limited_Staking`
  606, `USDCReceiver` 727, `xlCHI` 1623, `FLOKITAMAInu` 687, `VRFCoordinator` 1086, `RBXStakeManager` 374. The other three belong to the
  group below: `BundleExecutor` 97, `FlashBotsMultiCall` 62, `DELTA_Rebasing_L..` 1533.
- Third unseen sample (1f 2f 51 bd c9 cd d8 e4 e9 fb; 10,270 files, 6,101 compiled): 873 alerts, 806 decided (IGNORED 788, DIFFERS 18) in 536
  near-duplicate clusters, 132 reached without forcing. No alert is wrong because of a test inside the function. `MigrateERC20` 290 is marked as read
  only because the run returned too short an array. `RESULT_unused_return_0ab89a1_unseen3_2026-12-22.jsonl` has every site.

**Failures that another contract would catch: a gap in every count above.** The check replaces other contracts with stubs that always succeed. So it
misses the case where the tokens are needed right after: `token.transferFrom(user, this, x); router.swap..(x, ..)`, or
`pair.transferFrom(user, pair, x); pair.burn(to)`. If the transfer failed, the next call would normally revert, unless the contract already held enough
tokens. Under "calls whose failure reverts anyway" a reviewer may call these alerts wrong.
| sample | decided alerts | of this kind |
|---|---|---|
| third unseen (read by hand) | 806 | 28, in 25 clusters |
| second unseen (text search only) | 817 | about 38 |
| first unseen (text search only) | 807 | about 16 |
| the 7,448 files (text search only) | 1,668 | about 51 |

If all 28 count as wrong, the third sample is 778 of 806 right (96.5 %), below 98 %. The earlier statements "1,648 of 1,650", "2 wrong" and "1 wrong"
count only faults visible inside the function. The text search gave 24 in the third sample: 1 false and 5 missed against reading by hand.

## Rule v13 at 8f62702 (PR 20): silent when the next call needs the tokens (2026-12-22)
- All files read so far, against 0ab89a1: nothing gained, 192 alerts lost (unique). 27 of the 28 above are gone; `ZapYveCrv` 808 stays. Claude read the
  192 by what follows the call: about 16 are real cases that the rule now misses, because the next call only keeps books or uses another asset
  (`BettingRouter` 1051, 1240, 1244, 1248; `TheAbyssDAICO` 996; `Market` 623; `LnLinearStaking` 1204; `DarknodeRegistry` 938; ...), or because an early
  `return` is ignored (`W12Crowdsale` 261). This costs recall, not precision.
- Fourth unseen sample (16 2c 2d 44 9a 9b ac c0 c1 e7; 10,501 files, 6,221 compiled): 774 alerts, 711 decided (IGNORED 673, DIFFERS 37, HANDLED 1) in
  475 near-duplicate clusters, 133 reached without forcing. No bool is read. Later calls were checked by reading, because the stubs always succeed.
  - Wrong, 1: `Wforcer` 18. `if (this.balance <= startBalance) revert();` after the call catches the failure.
  - Borderline, 2: `UniV3Adapter` 664 pays inside a Uniswap callback, so the pool would revert; `MCDCreateTaker` 1499 sends collateral that the
    flash-loan contract needs next.
  - Right as read: 708 of 711 if the borderline ones count as wrong. One-sided 95 % lower bound on clusters: 98.4 % with 3 wrong, 99.0 % with 1.
    This is Claude's reading of public files that may overlap D3, so it is not a certificate.
- A function that only moves the tokens while its caller makes the later call: 0 cases among the 100 decided alerts in internal functions, apart
  from the callback above. In the older files 5 alerts repay a loan or a swap inside a callback (`LQTYWBTCArb` 104, `flashIt` 228, `flashItGen` 220,
  `FlashLoaner` 257, `SorbettoFragola` 2687).

## Rule v13 at 4ae8fc8 (PR 20): only silences alerts of 8f62702 (2026-12-22)
- All files read so far (14,187 files, 26,654 call sites, the same sites in both runs): nothing gained, 63 alerts lost, 39 unique. All 8 faults named
  above are gone. Claude read the 39: 17 are right to drop, 7 are unsure (`ApeBot`, a bot that forwards any call), 15 are real cases now missed.
- The 15 come from the callback exemption. It covers everything a callback runs, so fees and profits paid to an owner are silent too (`KashiFlash` 433,
  `MCDSaverFlashLoan` 1369), also when the same helper is called from elsewhere (`TradingBot` 310). `ForeignOmnibridge` 2128 is silent only because the
  internal function is named `_receiverCallback`.
- On the fourth sample 771 of the 774 alerts remain, 708 decided in 472 clusters; the 3 dropped are the wrong one and the two borderline ones. The fix
  was made after seeing them, so "0 wrong in 708" is not a measurement. The figures for 8f62702 stay the ones to quote.

**Known limit of the check.** Balances start at 10^24 tokens and 10^20 wei. A later test of an absolute balance (`== 0`, `== expected`) is then false in
both runs, is forced in both, and the check reports IGNORED or DIFFERS although a real failure would revert. A later `>= amount` is true in both
runs for the same reason. Read by hand any alert with a balance test after the call. Claude did this by
text search in both samples: the cases are the ones named above, and none is among the 1,650 decided alerts of the first table.

## What this proves
| proves | does not prove |
|---|---|
| nothing in the function reads the bool | that this token can return false at all (many revert instead) |
| the transaction still completes when the call fails, if every other contract it calls succeeds | that somebody can make it fail, or that money is lost |
| the same for every caller path that was run | that a path reached by forcing branches can happen on chain |

For a bare statement the first row is almost true by construction, so 99.9 % measures the rule against the code, not against a reviewer.
It can replace reviewers for the question "is the bool dropped and does the call go on". It cannot replace them for "does this count as
UnusedReturn", for the undecided alerts, or as the independent confirmation of the 98 % goal unless the owner first fixes that goal as a
property of the code. The rows must not be counted as certification alerts: the folders may overlap Zellic D3.

```
SOLC_DIR=DIR python3 unused_return_exec.py FILES.txt OUT.jsonl          # DIR: solc-v0.8.28, ... ; needs eth-hash[pycryptodome]
SOLC_DIR=DIR python3 test_unused_return_exec.py                         # also needs pyrevm, for the comparison
```
The interpreter was compared with revm on 5,127 calls to functions of 220 real files: 5,118 equal, 9 differ, all in functions that read the block
time or number, which the two set differently.
