# Roadmap → 98% family-wise on ~7 classes

> **Corrected 2026-12-22.** No class has 245 independent clusters with confirmed labels (local count, 2026-12-22). The counts below are labelled families, not independent clusters or
> alerts, so their "PASS" / "certify-track" marks do not hold. Recount: `../ai_verdicts_integerou_v1/README.md`.

Classes in the simultaneous claim: DoS, TOD, UnusedReturn, DoSGas, Reentrancy, IntegerOU, CTU.
**Certification threshold = Bonferroni over K classes in the claim, 0 FP, one-sided 95% LCB ≥ 0.98:**
K=6 → **≥237** families · K=7 → **≥245** · K=10 → ≥263. Register the K you actually claim.
Rule: this is proven by ONE blind-holdout pass; thresholds are a necessary condition.

Owners: **L** = local agent (GPU, protected/family lists, external fetch). **H** = human (you).
**C** = cloud (this session; review/spec only now — sourcing is done).

## Phase 0 — Confirm & record  (L, ~15 min)
- Push the response letter to `claude/confident-mendel-pqksv9` (external op → needs your OK).
- release_v2: add a dated **RETIRE** addendum to its README (keep as T4-AGENT reference, never
  gold, excluded from holdout).
Exit: letter on branch; release_v2 marked retired.

## Phase 1 — Fix the leakage  (L, ~1 h)  ← BLOCKS everything downstream
- Backup train/val. Near-dup CGT vs train/val; **remove the 322 CGT contracts + their near-dups**.
Exit: **0 CGT families remain in train/val** (verify by fp_sol); CGT reserved as certification gold.

## Phase 2 — Human review: agent-gold → real gold  (H, ~3–5 h)
Only human review promotes agent-gold to cert-usable gold. Priority order:
- **All 27 CTU-vs-AC** (small; resolves the taxonomy + gives clean CTU GOLD).
- **25-sample each**: Gas Gauge DoSGas, CGT swc=128, CVE-IntegerOU → establishes each pool's
  precision so SILVER-CVE-rule / runtime pools can be weighted/promoted.
- **CTU agent-gold sample** (L builds the sheet in cloud's format) → precision of the 1,696 pool.
Exit: verdict sheets filled; per-pool precision known; gold family counts per class fixed.

## Phase 3 — CTU prep: clone-dedup + DE-MUTANT + val  (L, ~2 h)  ← FLAG 1 fix
- Collapse cross-chain clones on the 1,696 fn / 1,332 files → **real CTU family count**.
- **De-mutant:** the current CTU train is 68% synthetic (3,132 guard-removed mutants / 4,585).
  **Drop (or hard-down-weight to ~0) all 3,132 mutants**; synthetic injection must never reach
  gold or holdout, and teaches an artificial "missing-guard" pattern. Train CTU positives come
  from the **real** pool only (~1,450 real + the reviewed agent-gold files).
- **Fix CTU val = 0 positives:** put a family-disjoint slice of real CTU positives into val so a
  CTU decision threshold can be calibrated at all (Phase 6 needs it).
Exit: CTU = real families only (0 mutants in train/val/gold); CTU val has positives; real-family
count known — confirm ≥ (245 + ~20% holdout reserve) feasible, else CTU → precision-coverage and
K drops to 6 (threshold 237). (Same step: unmask/mine TOD negatives — FLAG 2 — so TOD val has
enough negatives for FP estimation.)

## Phase 4 — Holdout spec, pre-registered  (L writes, C reviews, ~1 h)
- **L writes the spec** (only L has protected + family lists): which families → holdout
  (CGT + Gas Gauge + ~20% reviewed-real CTU), split ratio, clone-closure method, population =
  prevalence-representative, the K and per-class N. Freeze/register it BEFORE any holdout peek.
Exit: frozen spec committed; C has reviewed it.

## Phase 5 — Rebuild train + holdout via the SAME corpus pipeline  (L, ~6 h)
- Adapter → pilot → full chunked job. Both train and holdout go through sol→AST→slice identically
  (no enrich-construction scoring). Family-separated (clone-closed); CGT / Gas Gauge / CTU-20% →
  holdout only.
Exit: train + holdout built; **family-disjoint verified (0 overlap)**; dedup vs
protected + holdout + CVE-holdout done.

## Phase 5b — Label-head granularity  (L, before training)  ← FLAG 3 fix
- The trainer currently merges **DoS+DoSGas** and **UnusedReturn+UncheckedCall** into single
  heads. Certification is **per CL10 class** — a merged head cannot produce a separate DoSGas or
  UncheckedCall precision.
- **Split the heads so each certified class has its own output**: DoSGas ≠ DoS, UncheckedCall ≠
  UnusedReturn. Re-map the training labels accordingly (DoSGas = Gas Gauge runtime + CGT gas-limit;
  UncheckedCall = its own gold), keeping the CL10 taxonomy.
- If a clean split is infeasible, **restate the claim at the merged granularity** — but then
  DoSGas and UncheckedCall are NOT separately certified classes (the 7-class claim shrinks).
Exit: scoring heads map 1:1 to the CL10 classes in the claim; DoSGas/UncheckedCall have own heads.

## Phase 6 — Train + set thresholds  (L, GPU)
- Train on top-up train (GOLD + measured-weight SILVER). Per-class decision thresholds set on
  **calibration / LTT**, never on the holdout.
Exit: thresholds frozen on calibration; model frozen.

## Phase 7 — Blind holdout certification  (L, ONCE)
- Run the frozen model once. Per class: one alert per family (first event), count TP-families at
  **0 FP**; family-wise Clopper–Pearson LCB.
- **PASS** a class if clean alert-families ≥ N (245 at K=7 / 237 at K=6). Classes short of N →
  report precision-coverage with abstention honestly.
Exit: certification report: per class PASS (≥N @ 0FP → 98% LCB) or coverage.

## Expected landing
- **DoS / TOD / UnusedReturn / DoSGas / Reentrancy**: support already ≥ 237–245 → expected PASS if
  the holdout yields the alert-families at 0 FP. **DoSGas + UnusedReturn require the Phase-5b head
  split** (else they can't be scored as separate certified classes).
- **IntegerOU**: PASS after Phase 2 promotes the 480 CVE-rule pool (CGT-exploitable+manual ≈94 alone
  is short).
- **CTU**: PASS only after Phase 3 **drops the 3,132 mutants**, clone-dedup leaves ≥245 real
  families (holding ~20% out), **and real CTU positives are in val**; else precision-coverage.
- **AccessControl / Timestamp**: precision-coverage with abstention (not in the family-wise claim).

## 4 actions — cloud recommendation (confirm to L)
1 push letter: **yes**. 2 remove CGT from train/val: **yes, required, before rebuild**.
3 release_v2 **RETIRE** addendum: **yes**. 4 rebuild (adapter→pilot→full): **yes, but only AFTER
Phases 1–4** (CGT pulled, CTU deduped, holdout spec frozen) — not before. Holdout spec: **L writes
& pre-registers, C reviews** (L owns the protected/family lists).
