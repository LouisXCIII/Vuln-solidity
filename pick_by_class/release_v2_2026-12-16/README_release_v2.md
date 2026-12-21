# release_v2 (2026-12-16) — agent-labelled function dataset, waves 1–4

Built by `build_release_v2.py` (committed). Data files are LOCAL ONLY (they contain Zellic D2 sources, licence unverified): never commit or mirror them.

## What it is
- 5956 training rows (function × class) from the AGENT_LABEL waves 1–4: two isolated agent raters, agreed verdicts plus Sonnet tie-break; definitions of agent-labels A11 and A23 (TOD includes the ERC20 approve race; UnusedReturn = dropped bool of a raw ERC20 transfer / unchecked send/call, A11; TOD first-come displacement VULN when there is an incentive; ERC4626 without minShares SAFE unless the price can be moved; open initialize() AccessControl VULN; admin-token CEI not Reentrancy).
- Same row schema as release_v1 `trainset_v1_final.jsonl.gz` (id, cls, role, label, weight, tier, source, family, group, cluster, pair, file, func, ls, le, ge08, ref, code, callee_code, gate_note) plus provenance, how (agreed | third_rater), wave, era (old < 0.8 ≤ new, unknown = no pragma), mech, sublabel, item, split.
- role `pos` / label `1` = VULN for `cls`; role `neg_verified` / label `0` = SAFE for `cls` only (NOT a negative for other classes; there are no OtherLogic hard-negatives in v2).
- tier `T4-AGENT`. Sources: smartscan (pre-0.8 Etherscan), Zellic D2 label part (modern), and trainset_v1 rows re-rated by agents.

## Counts (train + val)

| class | VULN | SAFE | VULN rate |
|---|---|---|---|
| AccessControl | 72 | 494 | 0.13 |
| CallToUnknown | 16 | 360 | 0.04 |
| DoS | 91 | 728 | 0.11 |
| IntegerOU | 63 | 1019 | 0.06 |
| Reentrancy | 22 | 658 | 0.03 |
| TOD | 355 | 513 | 0.41 |
| Timestamp | 67 | 657 | 0.09 |
| UnusedReturn | 451 | 390 | 0.54 |

By class × era × split (VULN/SAFE):

| class | era | split | VULN | SAFE |
|---|---|---|---|---|
| AccessControl | new | train | 17 | 239 |
| AccessControl | new | val | 2 | 50 |
| AccessControl | old | train | 38 | 157 |
| AccessControl | old | val | 10 | 32 |
| AccessControl | unknown | train | 5 | 15 |
| AccessControl | unknown | val | 0 | 1 |
| CallToUnknown | new | train | 0 | 177 |
| CallToUnknown | new | val | 1 | 40 |
| CallToUnknown | old | train | 9 | 120 |
| CallToUnknown | old | val | 4 | 20 |
| CallToUnknown | unknown | train | 2 | 3 |
| DoS | new | train | 4 | 234 |
| DoS | new | val | 3 | 38 |
| DoS | old | train | 67 | 349 |
| DoS | old | val | 7 | 70 |
| DoS | unknown | train | 8 | 30 |
| DoS | unknown | val | 2 | 7 |
| IntegerOU | new | train | 2 | 246 |
| IntegerOU | new | val | 1 | 55 |
| IntegerOU | old | train | 48 | 564 |
| IntegerOU | old | val | 8 | 98 |
| IntegerOU | unknown | train | 3 | 44 |
| IntegerOU | unknown | val | 1 | 12 |
| Reentrancy | new | train | 5 | 245 |
| Reentrancy | new | val | 0 | 37 |
| Reentrancy | old | train | 14 | 314 |
| Reentrancy | old | val | 2 | 48 |
| Reentrancy | unknown | train | 1 | 12 |
| Reentrancy | unknown | val | 0 | 2 |
| TOD | new | train | 62 | 272 |
| TOD | new | val | 11 | 52 |
| TOD | old | train | 220 | 147 |
| TOD | old | val | 42 | 33 |
| TOD | unknown | train | 15 | 7 |
| TOD | unknown | val | 5 | 2 |
| Timestamp | new | train | 5 | 248 |
| Timestamp | new | val | 2 | 59 |
| Timestamp | old | train | 46 | 278 |
| Timestamp | old | val | 11 | 50 |
| Timestamp | unknown | train | 3 | 20 |
| Timestamp | unknown | val | 0 | 2 |
| UnusedReturn | new | train | 95 | 128 |
| UnusedReturn | new | val | 30 | 32 |
| UnusedReturn | old | train | 226 | 186 |
| UnusedReturn | old | val | 31 | 34 |
| UnusedReturn | unknown | train | 58 | 10 |
| UnusedReturn | unknown | val | 11 | 0 |

## Files
- `trainset_v2.jsonl.gz` — train + val rows (`split`: train / val = sha256(family) 85/15; family-disjoint).
- `resolved_v2.jsonl.gz` {id, sha, how, n_files} + `files_v2.jsonl.gz` {sha, text} — the full source file of every row (ls/le are 1-based lines of that text; all 5956 spans verified to match `code`).
- `eval_agent_gold.jsonl.gz` — 1382 agreed agent-gold kit rows (480 / 714 / v2_66 / human_gold kits), all classes; never train on it.
- `eval_v7v8_reserve.jsonl.gz` — 489 labelled v7 / v8 items from the Zellic D2 EVAL RESERVE (modern), with `ipw_weight` and `stratum` (use weighted AP); raters Opus + Opus.
- `held_sublabels.jsonl.gz` — 202 rows of held sub-labels (IntegerOU_RECIPIENT_ADD, IntegerOU_PPS, AccessControl_NAMED_CTOR): not training labels until the user decides.
- `MANIFEST.json` (sha256 of every file), `STATS.json`.

## Exclusions applied
Unlabelled / UNSURE items (135), QC items, held sub-labels, `features.excluded_ids()` (protected sets, MUST_EXCLUDE, DHL ≥ 2025), every row and family of any eval kit (140), every D2-reserve contract; D2 functions hitting a protected set were dropped when the pools were built. Assertion in the builder: no train/val family appears in either eval file.

## Run the existing pipeline on it
```sh
cd buildVocab/trainning/dataset
export PIPELINE_FIX_V3=1 PIPELINE_FIX_V4=1 PYTHONHASHSEED=0
(ulimit -v 12000000; /home/lvnhuong/anaconda3/bin/python3 -I pick_by_class/slices_v3/build_trainset_slices.py --stage run --workers 6)   # sol -> clean -> compile -> AST -> anchors -> PDG slices + fn_entry + decl units -> pick_by_class/slices_v3/units.jsonl.gz
```
`slices_v3/build_trainset_slices.py` is the slices_v2 builder with only the input paths changed (diff = 3 path lines + a header line). Then train as for v1 on the units file (tokenizer_v10 / train_slice), splitting by the row `split` / `family`.

## Caveats (read before reporting numbers)
- Labels are agent-rated (AGENT_LABEL), not human gold. Waves 1–3 used Opus + Fable; wave 4, v7 and v8 used Opus + Opus (Fable at its usage limit) — same-model raters, agreement is optimistic.
- Reentrancy (22 VULN) and CallToUnknown (16 VULN) are too few to train a reliable head; IntegerOU (63 VULN, 6%) and Timestamp (67) are thin. UnusedReturn and TOD are the usable heads.
- VULN by era: 783 old (93% smartscan), 240 new (81% Zellic D2), 114 unknown pragma. Modern positives are template-heavy (token clones: approve race, zero-min swaps, swapBack call). Report results by era.
- UnusedReturn labels measure the A11 pattern (bool ignored), not exploitable loss; the frozen rules v12 already reach weighted AP 0.953 on modern UR (v8).
- `eval_v7v8_reserve` is a stratified, IPW-weighted sample: use the weights; plain AP / accuracy on it is biased.

## Smoke run (2026-12-16)
- Pipeline: `slices_v3 --stage run --sample 400 --workers 4` → 400/400 rows resolved, 378 files, 18,915 units (169 POS, 817 NEG labelled cells);
  34 smartscan files fail AST (old pragmas). Analyzer-anchor unit recall on VULN rows: UR 0.79, TOD 0.73, IntegerOU 0.75, AC 0.50 (pipeline
  coverage loss, as in v1). `SUMMARY_sample400.json` in slices_v3/.
- Model: `TRAINSET_UNITS=pick_by_class/slices_v3/units_sample400.jsonl.gz python3 -I u1/slice_train/train_slice.py --mode final --classes TOD
  --epochs 1 --out DIR` ran end to end on GPU (1 epoch, 1,707 train groups, loss 0.74 → 0.69, checkpoint written). No accuracy claim.
- Note: train_slice.py adds every TRAINSET_UNITS unit as split `train` and evaluates on U1 val pairs; to use the release_v2 `split` (and the
  eval files) the trainer must read the row split from the units — the units file carries row ids, so map unit labels → trainset_v2 `split`.

## ADDENDUM 2026-12-21 — release_v2 RETIRED (user decision)
release_v2 is retired as a training source: it is kept only as a T4-AGENT reference (agent labels, never gold) and is excluded from
every rebuild and from the certification holdout. Reason: 1,434 / 4,417 train rows overlap protected sets (incl. Zellic D3 664 train /
103 val, the H1 holdout). Use the hashed file contents (trainset_v2.jsonl.gz, 5,208 rows by hash) rather than the README counts when
deduplicating the holdout against release_v2 families. Roadmap: pick_by_class/tiered_corpus_v1/ROADMAP_98pct_7classes_2026-12-21.md
(cloud fd588f2), Phase 0.
