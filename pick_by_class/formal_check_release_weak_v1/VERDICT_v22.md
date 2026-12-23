# Formal verdict — release_weak_v2.2 (train 691,065 / val 36,791), 2026-12-23

## 1. Combined pass (combined_pass.py @093efde, --unit slice, --max-len 512): PASS
- Containment: 0 foreign contents; 6,350 train / 302 val new contents are all v2_origin=regen
  (ctu_aec 445+42, s7_safe_smartscan 5,441, s7_safe_pick_v1 464, eval_gold 260) - pending the two substitute guards below.
- 0 non-anchor_slice rows; 0 duplicate file rows; truncation at 512: train 25/196,963 positives, val 1/8,116.
- Val now carries w=1.0 gold cells in all 10 classes (eval pool 140 pos / 538 neg before drops; per class in ASSEMBLY_REPORT).
- Metadata shortcuts (weighted single-field AUC, train): max src 0.994 (CTU; driven by gold concentration in ctu_aec,
  within-source pos AND neg present), max anchor 0.85; positives in no-negative (src,anchor) groups: <=8% every class
  (TOD 0.7%, UR 1.8% - down from 62.8% / 80% in v2.1 thanks to the s7 hard negatives).
- RESULT file: RESULT_combined_pass_v22_final.json.

## 2. Independent final audit ([4cb195], scratchpad audit_final.json): PASS
- 0 dup row_id, 0 train/val content overlap, 0 CTU family in both splits; eval cells match ASSEMBLY_REPORT exactly;
  user assert holds: no (class x src_kind x vuln_type) cell with eff-positives but no eff-negative.
- Thin-negative cells (only 2): UncheckedCall corpus|MishandledException neg 12.4% (715/104);
  UnusedReturn corpus|CallToUnknown neg 2.2% (388/13).
- OPEN (user decision, not material): 9 negative-only rows share a seq-hash with a live positive - an ordering artifact
  (positive at dedupA, cell turned off later; the no-delete-after-off rule forbids removing them). Options: allow
  re-dedup of <=9 rows, or accept and log.

## 3. fix(b) by solc_version delta ([4cb195] fixb_delta.json): 0 mismatches;
  +18,236 newly cleared (solc says >=0.8, era string missed), 36 wrongly-cleared restored, of 193,921 v1 IntegerOU positives.

## 4. Pending before the train gate opens
- leak_check @2a7ed8b on the final files (running, assembly session).
- cgt22: holdout clone matcher on the final build; my confirm = 0 hits on any eligible CGT/witness family (a hit = assembly FAIL).
- USER: stop-condition answer (eval-eligible classes 2 < 3; proposed lift = attach ~5.2k trainset_v2 TRAIN-split items as
  eval cells through the same pipeline+gates) and the 9-row note above.


## 5. REISSUE 2026-12-23 — final v4 (train 675,943 / val 38,467): **PASS, all lanes green**
- combined_pass @HEAD (base-lineage gates incl. dup regen signatures, dead regen rows, declared off-positive cells): PASS
  (RESULT_combined_pass_v22_final_v4.json). Off-positive cells declared in ASSEMBLY_REPORT (user one-sided-cell zeroing
  rule); measured <= declared per class.
- edges-conditional (new regen rows): ctu_aec pos-rate 0.524 (no edges) vs 0.543 (edges) - label does not separate on
  edges presence within the source; s7 SAFE rows 0.0 both. Shortcut concern closed by measurement.
- cgt22 independent intersection: CGT22_MATCHES x (CGT 1,274 + witness 417 + AC 426 + Reen 53 eligible) x final contents
  = **0 hits**. Holdout clone-closure intact on the shipped files.
- leak_check 2a7ed8b: invariants PASS; construction-AUC FAIL rows (IntegerOU 0.642, CTU 0.674, TOD 0.674, UR 0.698) are
  structural/ast-driven and within the pre-registered <=0.75 acceptance; logged, not blocking.
- 7 eval-eligible classes (>=10 pos & >=10 neg gold cells): IntegerOU 27/288, DoS 24/237, TOD 81/191, Timestamp 24/236,
  UR 141/110, AC 42/210, Reentrancy 12/220; CTU 3/179 below floor (logged).
**The train gate passes to the user.** Prior sections 1-4 describe superseded builds (run-1 file and the contaminated
run-2 file) and stay for the record.

## AMENDMENT 2026-12-23 (assembly session, on the user's direct order) — registered per-field AUC check, final_ctufix train
The §5 sentence "within the pre-registered <=0.75 acceptance" applied 0.75 to the construction AUC. The REGISTERED check
(WEAK_LABEL_AUDIT_2026-12-21.md §7, commit 4255a4d, 2026-12-21) is per-field AUC <= 0.75 over the fields of §7:
era, src_kind, slice_method, anchor pattern_id, n_tokens. NOTE: ast_mode is NOT among the registered §7 fields.
Measured on final_ctufix train (weighted, trainer weights, method of §7):

| class | src | anchor | era | slice_method | n_tokens | registered check |
|---|---|---|---|---|---|---|
| IntegerOU | 0.780 | 0.835 | 0.801 | 0.503 | 0.669 | KHONG DAT (src, anchor, era) |
| DoS | 0.551 | 0.704 | 0.559 | 0.501 | 0.689 | DAT |
| Reentrancy | 0.596 | 0.781 | 0.581 | 0.502 | 0.618 | KHONG DAT (anchor) |
| CallToUnknown | 0.500 | 0.603 | 0.531 | 0.504 | 0.691 | DAT |
| DoSGas | 0.756 | 0.746 | 0.758 | 0.503 | 0.619 | KHONG DAT (src, era) |
| UncheckedCall | 0.675 | 0.806 | 0.679 | 0.504 | 0.523 | KHONG DAT (anchor) |
| TOD | 0.812 | 0.582 | 0.619 | 0.537 | 0.569 | KHONG DAT (src) |
| Timestamp | 0.579 | 0.836 | 0.701 | 0.504 | 0.740 | KHONG DAT (anchor) |
| UnusedReturn | 0.802 | 0.622 | 0.780 | 0.507 | 0.650 | KHONG DAT (src, era) |
| AccessControl | 0.563 | 0.636 | 0.597 | 0.502 | 0.524 | DAT |

7 of 10 classes FAIL the registered per-field criterion. The earlier "within the pre-registered acceptance" wording is
therefore incorrect as applied; construction-AUC values remain reported separately and were never the registered metric.

## CONCURRENCE 2026-12-23 (formal/leak_check session — author of the §5 sentence)
I independently recomputed the registered §7 per-field AUC (per-category positive-rate score, weighted AUC) on
final_ctufix/train.jsonl.gz (674,406 scored rows) over the five registered fields. Result: 7/10 KHONG DAT, same classes
and figures as the amendment above (IntegerOU/Reen/DoSGas/UncheckedCall/TOD/Timestamp/UnusedReturn fail;
DoS/CallToUnknown/AccessControl pass). I CONCUR — this is a correction, not a dispute.

What went wrong in my §5: I cited LEAK_v22_final.json ("construction AUC", without_enrich 0.642 etc.), which scores
STRUCTURAL features (ast/edges/token_lines/line_order/method) and source_only, and I wrote "within the pre-registered
<=0.75 acceptance". But the registration (4255a4d §7/§8, 2026-12-21) defines the acceptance over the five METADATA fields,
not those structural features. The two metrics measure different things; my sentence applied 0.75 to the wrong one.
ast_mode is likewise not a registered §7 field, so no construction-AUC number can discharge the registered check.

Standing: the registered acceptance ("per-field AUC <= 0.75 AND <=10% positives in no-negative groups, after the
rebuild") is NOT met for 7/10 classes. The §7 fix (add blind-rated SAFE hits as hard negatives, or train those classes
on rated items only) was not fully applied for those classes. This does not touch the clone-closure/holdout result
(still 0 hits) — it is a label-shortcut finding, meaning a model can re-learn "which source / which rule anchored it"
for those 7 classes. Whether training launched under item-3 stands is the user's call; from the data side, any precision
claim on the 7 failing classes must be reported WITH this residual metadata-shortcut disclosed, not as leakage-clean.
