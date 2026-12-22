# Deep research v3: audit-firm ecosystem + formal verification (2026-12-22)

Broadening past academic corpora and on-chain trackers into two under-tapped spaces: the
audit-contest/firm ecosystem (Solodit/Sherlock/Cantina/CodeHawks/Bastet) and formal verification
(property-proven gold). Honest conclusion up front: both are **fresh and mostly clone-free vs the
Code4rena-derived train**, but they are either **unstructured (PDFs → high extraction cost)** or
**small** or **Code4rena-overlapping** — no easy big win; the structured fresh levers already in
motion (on-chain fetch, AC/Reentrancy miners) stay primary. Specifics below.

## Audit-firm ecosystem
- **Solodit (Cyfrin)** — the broadest aggregator: 8k–20k+ findings from **CodeHawks, Code4rena,
  Sherlock, Cantina** and firms, filterable by severity/category/tags. BUT **no official API/bulk
  export**; findings are links (text + repo refs), not a source dump. Entry points: the Solodit
  Content GitHub repo + a 3rd-party `BowTiedSwan/solodit-api-skill` (MCP, unofficial). Value:
  systematic per-class pull of **non-Code4rena** findings (Sherlock/CodeHawks) = clone-free vs our
  train. Cost: scraping + materializing source per finding.
- **Sherlock** (`sherlock-protocol/sherlock-reports`, public, cloud-cloned to assess): **313 PDF
  audit reports** — fresh, expert, non-Code4rena (clone-free) but **unstructured**. Extraction =
  PDF→finding→fetch audited-repo source→map CL10. High cost; a longer-term lever, not drop-in.
  Cantina: mostly **private** findings → unavailable.
- **Bastet** (arXiv 2606.03387): **4,402 expert-labeled findings from 394 Code4rena reports** —
  structured + expert, the biggest labeled set here, BUT **Code4rena-derived → overlaps FORGE/train**
  → dedup hard; net clone-free gain limited. Check the paper for a released repo.
- **Web3Bugs** (`JerryKwan/Web3Bugs`, GitHub) — Code4rena bug compilation (overlap, same caveat).

## Formal verification — gold-by-proof (strongest tier, clone-free, small)
- **Sainas et al. `fsainas/contracts-verification-benchmark`** (GitHub, cloud-fetchable): **323
  Solidity verification tasks** (contract + property + **manual ground truth**), SMTChecker vs
  Certora. Property-proven = the strongest gold tier, independent of the exploit corpora → clone-free.
  Small but pristine anchors (esp. IntegerOU/overflow + assertion properties).
- **Bartoletti et al.** (arXiv 2509.19153): **2,034 verification tasks** with mutations +
  counterexample-producing properties — larger; many are synthetic mutations (treat the mutated ones
  as train-only, not gold/holdout, per our no-synthetic rule).
- **Neuroforger** (arXiv 2605.31389): LLM-generated **certified violation witnesses** — witness-tier,
  but LLM-produced → adjudicate before gold.
- Note: SMTChecker rarely emits counterexamples; Certora counterexamples need manual spuriousness
  checks. So "proven-safe" is reliable gold-negative; "violation" needs a witness check.

## Honest assessment vs the clone-leakage wall
- **Clone-free? Yes** for Sherlock/CodeHawks/Solodit-non-C4 and the formal benchmarks (not in the
  Code4rena/SmartBugs/CGT train). **Bastet/Web3Bugs = Code4rena → overlap.**
- **Volume + cost:** the big fresh sets are unstructured (Sherlock PDFs) = expensive; the structured
  ones are small (Sainas 323) or overlapping (Bastet). **No cheap large clone-free win here.**
- So these **supplement**, they don't replace, the levers already running: on-chain victims (thin
  but steady), AC miner (~1,850), CTU agent-gold (1,115), Gas Gauge (331), IntegerOU CVE/SMT (427).

## Priority for local (when AC adjudication frees time)
1. **Sainas 323** (fetch `fsainas/contracts-verification-benchmark`): gold-by-proof anchors —
   immediate, clean, clone-free. Best ROI here.
2. **Solodit non-Code4rena pull** (Sherlock/CodeHawks findings by class via the content repo / API
   skill) → fresh clone-free AC/Reentrancy gold; medium cost.
3. **Bastet** if released: large expert-labeled, but dedup vs FORGE/train first (Code4rena overlap).
4. **Sherlock PDF extraction**: long-term, high-cost; only if a class still can't reach 245.
All: tier by evidence (proven > on-chain > PoC > expert-manual > agent-gold); dedup vs
train+protected+holdout; synthetic/mutation never to gold/holdout.

## Bottom line
The audit-firm + formal-verification spaces confirm there is **fresh clone-free gold**, but it is
**expensive or small** — no shortcut past the wall. Keep the running levers primary; add Sainas-323
(cheap gold-by-proof) and a Solodit non-C4 pull as the best new supplements.
