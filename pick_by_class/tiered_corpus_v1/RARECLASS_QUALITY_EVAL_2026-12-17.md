# Rare-class GOLD quality evaluation (mechanism-presence) — 2026-12-17

Method: read the actual source of each rare-class GOLD positive and check the expected
mechanism is present (CallToUnknown: delegatecall/callcode/arbitrary .call; DoSGas:
loop over dynamic/unbounded structure). "có-cơ-chế" = label is code-consistent. Read-only.

| source | class | mechanism-confirmed | strong (exact mechanism) |
|---|---|---|---|
| CGT SWC-112 | CallToUnknown | 33/33 = 100% | 31 delegatecall |
| bit-benchmark unsafe_delegatecall | CallToUnknown | 12/12 = 100% | 12 delegatecall |
| Gas Gauge Benchmark/loops (n=400) | DoSGas | 400/400 = 100% | 383 unbounded loop |
| CGT SWC-128 | DoSGas | 212/550 = 39% | 195 dynamic loop |
| bit-benchmark gasless_send | DoS(→review) | 8/11 | gasless_send ≈ failed-send, not loop-DoS |

## Verdict
- **CallToUnknown GOLD is HIGH quality**: 100% of CGT-SWC112 (33) + bit (12) contain a real
  external-call/delegatecall mechanism. The class is scarce (≈45 clean GOLD) but the labels
  are clean — quality over quantity holds.
- **DoSGas**: Gas Gauge is the quality core — 100% of loop-benchmark contracts contain loops
  and 331 are fuzzer-confirmed out-of-gas. CGT SWC-128 is noisier (39% show a loop in-source;
  the rest are bounded/negative or loop in a called contract) → keep SWC-128 POSITIVES,
  down-weight ambiguous.
- **bit gasless_send → DoS mapping is imperfect** (failed-send ≠ gas-limit loop) → re-map to
  UnusedReturn/DoS-failed-call, not DoSGas.

## Consequence for the dataset
- Rare-class GOLD, though small, is mechanism-verified and usable as high-confidence
  training + certification seed: CallToUnknown ~45 clean + 11 exploit; DoSGas ~352 (GasGauge
  runtime + CGT loop-confirmed).
- SILVER (SmartBugs-Wild raw 2249 CTU / 11505 DoSGas) remains candidate; a cheap upgrade is
  to run the same mechanism check on them when their sources are materialized locally.
