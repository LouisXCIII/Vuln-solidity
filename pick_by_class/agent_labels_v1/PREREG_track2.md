# PREREG Track 2 — family-level precision gate on a fresh Zellic pool D3 (written 2026-12-16, BEFORE D3 is fetched)

Status: frozen before use; changes only by dated addendum. User decisions (this session): run Track 2 and download ~6,000 D3
contracts ("Có, tải ~6.000"). Design input: DESIGN_track2_precision_gate_2026-12-16.md (formal session; sample-size table and
D2 supply numbers computed without labels).

## 1. Pool D3
- Source huggingface.co/datasets/Zellic/smart-contract-fiesta at a pinned revision sha (recorded in the manifest); listing =
  every `organized_contracts/<xx>/<id>` dir. Sanity check before selecting: the same listing with seed 20261215 must reproduce the
  D2 key order (first 2,000) exactly; otherwise stop.
- Selection: keys = sorted(listing) minus every D2 key; random.Random(20261220).shuffle(keys); keys[:6000]. Growth (only if §3
  counts fall short): continue the same shuffled order in blocks of 2,000, each block recorded by addendum before use.
- Local only (licence unverified), never committed; fetch with external_benchmarks/zellic_d3/fetch_d3.py (concurrency 1,
  Retry-After / backoff, verify byte-for-byte, never substitute a missing id).
- Exclusions before any use: the formal session's function-level dedup against every protected set and trainset (as A14 / D2
  intake); seal-hit contracts dropped; Vyper excluded.

## 2. Units, split and products
- Candidates per class: UnusedReturn — functions where the frozen rules v12 (rules_v12/template_rules.py @ 20b3bc3) fire, scored
  by v12-hit then by the S+D UR ensemble (A18 arm; product = rule, and rule ∪ model as secondary); TOD — the S+D+W4 ensemble
  (retrain_v8 recipe; score = 4-seed mean).
- Unit = near-duplicate cluster: greedy clustering of candidate functions at 4-gram Jaccard ≥ 0.5, computed before any rating;
  one candidate per cluster = the top-scoring function. Clusters split dev / holdout by sha256(cluster representative code) % 2,
  disjoint and fixed before rating.
- Clusters near-duplicate (J ≥ 0.5) to any wave 1–4 training item are flagged; results are reported on all clusters and on the
  no-neighbour subset.

## 3. Counting (no labels) and go / no-go
After dedup and scoring, count holdout clusters at candidate thresholds. Required alerted holdout clusters for a one-sided 95%
Clopper–Pearson lower bound: 0.98 → 149 (0 FP), 236 (1 FP), 313 (2 FP); 0.95 → 59 (0 FP). If 0.98 is out of reach even after
growth to 12,000 contracts, the target is lowered by addendum to the largest supported value BEFORE any rating, and stated.

## 4. Rating and gate
- Dev: rate every dev cluster candidate above a low floor (UR: any v12 hit; TOD: score ≥ 0.5); choose the highest-coverage threshold
  whose dev one-sided lower bound meets the target; commit threshold + model / rule hashes before any holdout item is rated.
- Holdout: rate every alerted holdout cluster candidate (precision) and a uniform random 100 non-alerted holdout candidates per
  class (recall / abstention). UNSURE = error for precision, positive for recall. One look.
- Raters for the decision: two different model families (Opus 5.5 + Fable 5.1) + Sonnet 5.5 tie-break (A5 gate) + QC with the A23
  definitions. If Fable is unavailable the result is reported with the same-model caveat and is NOT called final.
- Gate tool: precision_gate_v8 logic (exact binomial, dev → holdout); PASS iff holdout lower bound ≥ target.

## 5. Not claimed
A PASS is "precision ≥ target on agent-rated gold for this class and operating point on modern Zellic code", with coverage, recall
and abstention reported beside it — not overall detector accuracy.

## Addendum A1 (2026-12-16, after listing, BEFORE any D3 selection or download)
- The pinned listing (revision ec612458a66d1228180cb2c8a3dc923fb546e0c7) has 149,386 contract dirs (all 256 prefixes), not 48,087.
  The §1 check failed as written and selection stopped. Diagnosis: D2's "listing of 48,087" is exactly sorted(listing)[:48087]
  (cloud listing truncated inside prefix 52); with that, seed 20261215 reproduces the D2 order exactly (verified). So D2 was drawn
  only from hash prefixes 00–52 (about 1/3 of the dataset) — recorded as a D2 caveat (not uniform over the dataset; prefixes are
  content hashes, so no expected bias by content, but stated).
- §1 check is replaced by: sorted(listing)[:48087] with seed 20261215 must reproduce D2 (passes). D3 selection is over the FULL
  listing: keys = sorted(listing) minus the 2,000 D2 keys; random.Random(20261220).shuffle(keys); keys[:6000]. Everything else
  in this PREREG is unchanged.

## Addendum A2 (2026-12-16, BEFORE any D3 item is scored or rated) — reporting additions from cloud ERR-066
- UnusedReturn labels follow A11 ("bool of a raw ERC20 transfer ignored = VULN, also for protocol-fixed tokens / admin paths").
  A UR gate result is therefore stated as "precision for the A11 dropped-bool pattern", not as "exploitable loss".
- Reported separately (secondary, no decision): UR VULN rate on raw ERC20 calls whose token is protocol-fixed or known to revert on
  failure (callee is a named state token / the contract's own token / a standard router pair), using the items' notes + code.
- ERR-066 context (cloud, Opus+Sonnet, audited code): TOD non-approve both-VULN 0/34 (upper 0.074); its UR "0.25 optimistic"
  used the pre-A11 revert-aware definition, so it does not apply to A11 labels.
- User decision (2026-12-16, verbatim "đồng ý giũ A11"): A11 stays; cloud proposal (a) (token code unknown → UNSURE) rejected.
