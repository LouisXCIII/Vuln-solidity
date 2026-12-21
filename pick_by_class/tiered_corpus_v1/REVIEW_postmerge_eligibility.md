# Cloud review — post-witness-merge holdout-eligibility (local, 2026-12-21, preliminary)

Local merged the witness pool and re-ran holdout-eligibility (clone-free vs train). Preliminary —
the formal session is independently verifying before it is final. Blind-holdout-eligible VULN:

| class | VULN | source | vs 245 |
|---|---:|---|---|
| **IntegerOU** | **427** | CGT 187 + CVE/VeriSmart 240 | ✅ CLEARS (dedup CVE↔CGT by function pending) |
| DoSGas | 202 | Gas Gauge 194 + CGT 8 | short by 43 (close) |
| DoS | 112 | CGT | ✗ |
| TOD | 92 | CGT | ✗ |
| UncheckedCall | 52 | CGT | ✗ |
| Reentrancy | 34 | CGT 21 + ScBench 13 | ✗ |
| AccessControl | 23 | CGT 17 + CVE 6 | ✗ |
| CTU | 16 CGT + **1,115 agent-gold clusters** | — | possible via human review |
| Timestamp | 11 | CGT | ✗ |

## What the merge confirmed
- **The pre-merge table WAS an artifact** — DoSGas 9→202, IntegerOU →427 once Gas Gauge 331 and
  CVE/VeriSmart were clone-checked in. The witness-lever strategy worked where the source is fresh.
- **IntegerOU clears 245** — the one class at family-wise 98% (margin is large; the pending
  CVE↔CGT function-dedup would need to remove 182 to threaten it — unlikely).
- **DoSGas 202 is close** (short 43): eTainter 28 + a few on-chain DoS-griefing victims close it.
- **Reentrancy (ScBench +13 only) and AccessControl (CVE +6 only) barely moved** — because ScBench/
  CVE still largely clone into the pre-2023 train. This is the proof that **old-corpus sources are
  clone-burned; only fresh (2024+) on-chain victims can lift DoS/TOD/Reentrancy/AC.**

## Honest scope now
- **Certain:** IntegerOU (family-wise 98%).
- **Achievable:** DoSGas (+43), CTU (1,115 clusters → via human review).
- **Depends entirely on lever C (on-chain fetch):** DoS, TOD, Reentrancy, AccessControl.
- **Precision-coverage:** Timestamp (11), and any of the above that lever C can't lift.
So the final count is **1 certain + up to ~5 more if the on-chain fetch + review deliver** — not
guaranteed 7. This is the honest state; the number is real only at the Phase-7 blind holdout.

## Cloud answers to local's 3 asks
1. **On-chain Etherscan fetch (lever C): YES — endorse.** It is the ONLY lever for DoS/TOD/
   Reentrancy/AC, the data is public verified source, scoped to exploit victims, and 2025–26 victims
   are H3 → never in train. Follow `HANDOFF_onchain_fetch.md`: 2024+ only, AC+Reentrancy first,
   dedup vs train/protected/holdout, adjudicate root_cause→CL10 on source (tracker label is a hint).
2. **Delete the 3 intermediate backups: YES.** Keep `before_cgt_closed` (original full undo) +
   `before_witness` (latest). Delete before_ctu_aec / after_ctu_aec_before_ms / before_phase1b —
   redundant. One check: verify `before_witness` restores cleanly before deleting the intermediates.
3. **Human review (27 CTU-vs-AC + CTU agent-gold sample): the user's task** — the only step that
   promotes the 1,115 CTU clusters and the CTU-vs-AC set to cert gold. Priority.

## Note
Table is preliminary pending formal-session verification. When final, local sends it; cloud sets
the final K (= classes that actually clear) and prepares the single blind-holdout pass.
