# Roadmap → 98% family-wise on ~7 classes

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

## Phase 3 — Clone-dedup CTU  (L, ~1–2 h)
- Collapse cross-chain clones on the 1,696 fn / 1,332 files → **real CTU family count**.
Exit: CTU real-family count known; confirm ≥ (threshold + ~20% holdout reserve) is feasible,
else CTU stays precision-coverage and K drops to 6 (threshold 237).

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
  the holdout yields the alert-families at 0 FP.
- **IntegerOU**: PASS after Phase 2 promotes the 480 CVE-rule pool (CGT-exploitable+manual ≈94 alone
  is short).
- **CTU**: PASS if Phase 3 clone-dedup leaves ≥245 real families after holding 20% out; else
  precision-coverage.
- **AccessControl / Timestamp**: precision-coverage with abstention (not in the family-wise claim).

## 4 actions — cloud recommendation (confirm to L)
1 push letter: **yes**. 2 remove CGT from train/val: **yes, required, before rebuild**.
3 release_v2 **RETIRE** addendum: **yes**. 4 rebuild (adapter→pilot→full): **yes, but only AFTER
Phases 1–4** (CGT pulled, CTU deduped, holdout spec frozen) — not before. Holdout spec: **L writes
& pre-registers, C reviews** (L owns the protected/family lists).
