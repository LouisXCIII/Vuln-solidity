# detector_v2: v1 with its known wrong alerts taken away (2026-12-24)

`detector2.py` calls the frozen detector_v1 and removes alerts; it adds none. Off by default (`DETECTOR_V2`).

**Measured once on unopened BSC contracts: 98 % by AI grading, pooled (497 of 500) and without UnusedReturn (300 of 300).** It is the second attempt; v1 failed with 496 of 500. All TOD alerts are slippage, and both claims lapse if louis decides that slippage is not TOD. See `RESULT_v2.md`.

| change | reason |
|---|---|
| no alert when the dropped `transfer` is on the contract's own token | 2 of the 4 unconfirmed alerts in v1's one-time run |
| no alert when a swap path starts and ends with the same token | 1 of the 4 |
| `TOD_V15_SWAP_ROLE` (swap with minimum 0 by a role) is silent | 80 / 1 in development and 15 / 2 in the run of v1: 96.9 %, under the 98 % that `shapes.py` asks for |

Replayed on the opened files, the first change removes 4 of 3,234 alerts, the second none beyond the silent shape, the third 429 of 731 TOD alerts.
**v2 therefore says less than v1:** more than half of the TOD alerts are gone, most of them right.
Tests: `SOLC_DIR=DIR python3 -I test_detector2.py`, 24 checks. `PREREG_v2.md` is the protocol, `score2.py` its scoring, `decoy_kits2.py` its decoys, `measure_b_scan.py` the scan for claim B.
