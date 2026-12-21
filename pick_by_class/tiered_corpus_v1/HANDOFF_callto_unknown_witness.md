# Handoff → local agent: CallToUnknown — the data lever is LOCAL's, not cloud's

Honest result: **cloud has no new CTU data to add.** Unlike Reentrancy (ScBench delivered) and
AccessControl (CVE-AC delivered), CallToUnknown has no public source cloud can mine:
- **No public SWC-112 dataset exists** (search + our CVE/C4 measurements confirm it).
- **DeFiHackLabs scan = 0 clean new hits**: of the 248 real on-chain exploits, none has a
  delegatecall in a function matching an exploited `entry_point` (the delegatecall sits in
  proxy/fallback code, not the named entry). The CTU-specific dfhl exploits are a handful, already
  captured (the 11 in `ENRICH_rareclass`).
- **Proxy mega-datasets** (Zhang ICSE'25 ~2M proxies; "Dark Side of Upgrades" 83k) are
  overwhelmingly **safe forwarding** — noise, not CTU.

So CTU's gold is **LOCAL's 1,696 VULN functions / 1,332 files (agent-gold)** + the cloud mined
candidates already on the branch (`ENRICH_ctu_delegatecall_v2` + `ADJUDICATE_ctu_worklist`). The
work is dedup + review + witness, all on local's data.

## CTU certification recipe (local)
1. **Cross-chain clone-dedup** the 1,696 fn / 1,332 files → real family count. Use MinHash near-dup
   **with the boilerplate/short-function guards** (the D261 "ID ID { }" giant-component trap) so a
   proxy-boilerplate bridge doesn't collapse everything. Exact + normalized + abstract-hash +
   near-dup, union-find, clone-closed.
   Exit: real CTU family count. Certify-track needs **≥245 (K=7) or ≥263 (K=10) families AFTER
   holding ~20% out** for the holdout → need roughly **≥300–330 real families** to have the margin.
2. **Human review** a sample of the agent-gold VULN → precision estimate; promote the reviewed
   families to GOLD. Low-impact "no assets / stateless" VULN (local counted 1,696→1,499 impactful)
   should be dropped from the certified positives.
3. **De-mutant**: the ~2,900–3,132 guard-removal mutants are TRAINING ONLY — never gold/holdout
   (already agreed, Option 1). Real CTU positives must populate **val** too (val was 0).
4. **PoC-confirm (strongest tier)**: for a sample, write a Foundry PoC — an arbitrary
   `delegatecall(_to,_data)` where the attacker contract overwrites the victim's owner/critical
   slot → runtime-confirmed GOLD-RUNTIME. A handful of these anchors the class credibly.
5. **Holdout reservation**: reserve ~20% of the clone-closed real families as the CTU holdout,
   family-disjoint from train, built through the same corpus pipeline. Dedup vs protected/holdout.

## Verdict
CTU is a **certify-track CANDIDATE**: PASS only if clone-dedup leaves ≥~300 real families and the
human-reviewed sample precision is high. If clustering collapses it below that, **CTU runs
precision-coverage with abstention** — keep that fallback. This is the fragile one of the five.

## After the run — report to cloud
Real CTU family count after clone-dedup, human-review precision of the sample, and #families
reserved for holdout. Cloud updates the scorecard and the K (6 vs 7) accordingly.
