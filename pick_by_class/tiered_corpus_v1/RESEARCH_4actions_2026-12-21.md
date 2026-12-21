# Research: how to execute the 4 actions correctly (risks + verification)

Cloud review of the 4 actions the local agent listed. The dangerous one is #2; the sequencing of
#4 in the local table is premature. Details per task.

## Action 1 — push the response letter to the cloud branch
- **Purpose:** put the 3 corrections on-record on `claude/confident-mendel-pqksv9`.
- **How:** one commit containing only the letter, on top of the current cloud tip, then push.
- **Subtle risk:** local's pushes have NOT been reaching `LouisXCIII/Vuln-solidity` all week
  (verified by `ls-remote`: tip stayed at cloud's own commits; local's gh token reads invalid).
  So this can **silently fail again**. Also the letter commit must be **fast-forward on top of the
  live tip** (now `4945a54`) — if local's branch diverged, fetch the tip and add the letter on top,
  never force-push over cloud's commits.
- **Verify:** after push, `git ls-remote origin claude/confident-mendel-pqksv9` shows a NEW hash
  above `4945a54`. If not, the push failed → attach the letter instead. Low risk once it lands
  (plain doc, no protected content).

## Action 2 — remove 322 CGT + near-dups from train/val  ← THE RISKY ONE
- **Purpose:** CGT is the certification GOLD; any CGT family in train makes the holdout non-blind
  → certification invalid. This is the single most important fix.
- **How (must be clone-closed, not label-based):**
  - Removing only rows tagged `source=cgt` is **insufficient**. A train row tagged sbwild/scrawld/
    fiesta can be a **near-dup of a CGT contract** → leakage survives. Build a union-find clone
    component over {all train/val families} ∪ {CGT families} with exact + normalized + abstract-
    hash + MinHash near-dup, and **drop every train/val family whose component contains any CGT
    member** — whatever its source tag.
  - Keep CGT itself (holdout side); only train/val members of CGT-touching components are dropped.
- **The trap:** earlier analysis found a **giant transitive clone component** (≈99k/103k rows
  bridged by boilerplate + the `range(max(1,len(a)-4))` short-function collapse, cluster D261 =
  "ID ID { }"). A naive near-dup join will drag huge swaths of train into "CGT-near-dup" through
  boilerplate bridges and mass-delete train. **Use the boilerplate/short-function guards** (same
  ones the split uses); match on non-trivial function bodies only.
- **Verify:** re-run the clone join after removal → **0 CGT-touching families remain in train/val**;
  and **report the ACTUAL dropped count** (clone-closed, not the literal 929 — near-dup closure may
  be larger; if it balloons, the boilerplate guard is off). Backup first (local will).
- **Cloud can supply:** the exact CGT anchor set (addr + fp_sol + family) from the manifest so the
  join has a precise anchor — offer below.

## Action 3 — release_v2 → RETIRE
- **Purpose:** release_v2 is an old agent-labeled set (T4-AGENT); train/val overlap it, and its
  README/data mismatch (5956 vs 5208) is known. Retire = keep as reference, never gold, exclude
  from holdout.
- **How:** dated addendum in release_v2 README; **do not list release_v2 as a source in the Phase-5
  rebuild**; use the hashed data file (5208), never the README number.
- **Subtle risk:** "retire" must also mean release_v2 families that coincide with the holdout
  (CGT / Gas Gauge / CTU) are caught by the holdout dedup — otherwise an agent-labeled release_v2
  row could sit in the blind holdout. **Verify:** holdout dedup includes release_v2 families.
- Low risk; mostly documentation + a dedup check.

## Action 4 — rebuild train + holdout via corpus pipeline (~6 h)
- **Sequencing correction:** the local table says "run after step 2 (CGT removal)." That is
  **premature.** The holdout cannot be built until **Phase 3 (CTU clone-dedup)** and **Phase 4
  (holdout spec frozen)** are done — the holdout *is* CGT + Gas Gauge + ~20% reviewed-real CTU, so
  it needs the CTU family set and the registered split first. Order: 1 → 2 → human review (Ph2) →
  CTU dedup (Ph3) → spec (Ph4) → **then** rebuild. Running the 6 h job earlier = rebuild on an
  unspecified/leaky split = wasted.
- **How:** adapter → **pilot first** (catch bugs before the 6 h) → full chunked job. Both train and
  holdout go through the identical sol→AST→CFG/DFG→anchor→slice→tokenize path (no enrich-
  construction scoring; pilot showed 98.1% edge-slice by corpus formula).
- **Subtle risks:**
  - **Family-disjoint at generation**, not post-hoc quarantine (post-hoc quarantine was a flagged
    anti-pattern). Verify 0 family overlap train↔holdout.
  - **Population representativeness:** holdout must be **prevalence-representative**, not enriched-
    positive, or precision is measured on the wrong mix. Honor the registered spec.
  - **Determinism:** seed + resumable chunks so a crash doesn't corrupt the split.
  - **No peeking:** build only; thresholds come from calibration/LTT (Phase 6), the single holdout
    pass is Phase 7.
- **Verify:** train+holdout built; 0 family overlap; holdout population matches the frozen spec;
  pilot green before the full run.

## Bottom line
- **#1, #3:** low-risk, do them (watch the push actually lands; retire = exclude from holdout+rebuild).
- **#2:** do it, but **clone-closed with boilerplate guards**, measure real loss, verify 0 residual.
- **#4:** do it **last of the four and only after Phases 2–4** — not right after #2.
- **Approve all 4 with those conditions;** local writes & pre-registers the holdout spec, cloud reviews.
