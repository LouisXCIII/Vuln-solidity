# alert_filter_v1: drop the rule alerts that do not show their consequence when run (2026-12-23)

Off by default; nothing imports it. The filter runs code and uses no language model. **Every verdict below is by AI graders (Opus and Sonnet), not by people. 98 % is not shown.**

| file | what it does |
|---|---|
| `alert_filter.py` | which check belongs to which rule shape; keep or drop |
| `flow_exec.py` | new checks for Timestamp, TOD and DoS: two runs of the function are compared in a small interpreter |
| `test_flow_exec.py` | 12 small contracts, one of them a known miss |
| `PREREG.md` | protocol, committed (2c12475) before the new contracts were scanned |
| `RESULT_*.jsonl` | verdicts, no source |
| `measure/` | scripts as run (paths of the cloud machine) |

AccessControl and CallToUnknown use `exec_confirm.py` of PR 24, unchanged.

## New contracts (Polygon folders b0 to ff, 8,000 files, 7,672 compiled)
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

## Real attacks
76 development incidents of PR 22 in these four classes; the rules alert in the attacked function of 20. **The filter keeps 14 of the 20.** The rules were partly written from these incidents, so
the 20 is not recall; the 14 of 20 shows what the filter costs on bugs whose truth does not come from an AI verdict but from an attack (which function was attacked was read by Claude).
Lost: Num, HPAY, USDTStakingContract28, Pledge, MoonHacker (no check), Sushi Badger. Held incidents were not opened.

## Development data (the TOD and Timestamp checks were tuned on it)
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

## Notes and known faults
- 36,249 of 44,928 listed files were on disk when the list was made (the rest failed to download); 33,935 after equal texts; the first 8,000 of the random order were used.
- The wrapper `measure/filt.py` picked a wrong compiler version for some files; found and fixed on the incident data before any new alert was filtered.
- Timestamp: a draw is missed when the first run happens to lose (see the test). `exec_confirm.py` compiles without the optimizer, so "stack too deep" contracts are dropped. Fixing either
  would lose fewer right alerts. A stand-in router that refuses address 0 would remove `BuyKLIMA`. None is done: the measured version stays, and any fix needs new contracts.
- The 8,000 files are development data from now on for all four classes. Overlap with Zellic D3 was not checked: do not train or certify with these rows.
