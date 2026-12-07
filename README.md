# Solidity vulnerability detection pipeline (code snapshot 2026-12-07)

Pipeline: `.sol` → cleaning → compile (solc) → AST → **anchor** → **inter-procedural PDG** → **slicer** → **tokenizer** → model.
Files keep the project layout so the original imports and relative paths work unchanged. Code is byte-identical to the
working copy (hashes in `SHA256SUMS.txt`), except that tool/session names and temporary scratch paths were removed from comments and docs in 9 files (2 scratch-path defaults in `full10_winrecipe.py` and `external_benchmarks/vocab_v9/tokwrap.py` now point to `/tmp/scratchpad`). No datasets, test sets or checkpoints are included.

| Stage | Files |
|---|---|
| 1. Cleaning (comments, string-aware `//`, normalize) | `comment_lexer.py`, `v11_repro.py` (`normalize`), `secondAnalyzer.py` (`_fixv3_strip_comments`) |
| 2. Compile + compile fixes | `pick_by_class/slices_v2/compile_fix_v2.py`, `secondAnalyzer.py` (solc selection by pragma) |
| 3. AST | `solidityAST.py`, `functionCallGraph.py` |
| 4. Anchor (rule analyzer) | `vulnerability_analyzer.py` + `analyzer_rules_v4.py`, `reentrancy_v2.py`, `reentrancy_definition.py`, `dos_v2.py`, `acc_v2.py`, `tod_v2.py`, `tod_definition.py`, `integeruo_definition.py`, `timestamp_definition.py`, `anchor_labeling.py`; anchor→CL10 map: `external_benchmarks/_runs/v9_all/redteam_labels/class_map_v9_proposal.py` |
| 5. Inter-procedural PDG | `solidity_cfg_dfg_builder.py`, `solidity_pdg_slicer.py` (PDG part) |
| 6. Slicer (anchor slices + FN_ENTRY) | `solidity_pdg_slicer.py`, `anchor_slicing_integration.py`, `v11_repro.py` (`slice_at`), `slice_graph_v9.py` |
| 7. Tokenizer | v9: `tokenizer.py`, `VocabUpdater_v2.py`, `external_benchmarks/vocab_v9/vocab_v9.json`; v10 (role + nameclass): `vocab_v10/tokenizer_v10.py`, `vocab_v10/role_infer.py`, `vocab_v10/load_tok.py`; v10.1 (new, not pinned): `vocab_v10/tokenizer_v10_1.py`, `vocab_v10/role_infer_v101.py` |
| 8. Dataset build + slicing driver | `pick_by_class/build_pick_v1.py`, `pick_by_class/slices_v2/build_trainset_slices.py`, `label_unified_v9.py` |
| 9. Training | `u1/slice_train/train_slice.py`, `u1/pretrain_v1/pretrain_mlm.py` (self-supervised MLM), `model_graph_bilinear.py`, `compare_v12_ablation.py`, `ModelAdapted_BilinearAttention_FFT_RoPE_FINAL_v5_22.py` |
| Demo (one contract through every stage) | `pick_by_class/demo/run_one_contract.py`, `pick_by_class/demo/DemoBank.sol` |

## Completeness check against the user's chain (2026-12-07)
| Step | Status | How checked |
|---|---|---|
| sol → cleaning | in repo | `_buildVocab_root/CleanSourceCodes.py`, `Clean_Formated2.py` (original), `comment_lexer.py` + `v11_repro.normalize` (current, FIX_V4) |
| compiler | in repo | `secondAnalyzer.py` (pragma → solc), `pick_by_class/{slices_v2,expand_v1}/compile_fix_v2.py`; solc binaries/shim not included |
| AST | in repo | `solidityAST.py`, `functionCallGraph.py` |
| Anchor | in repo | analyzer + all rule/definition modules; dynamically loaded label modules (`label_unified_v9._load`): `external_benchmarks/_runs/v9_all/{label_rules_v9,strict_rules_d229,canon}.py`, `redteam_labels/class_map_v9_proposal.py`, `_runs/bccc_audit/{m1_mine,m4_sig}.py`, `_runs/fnanchor/tree_mv4/anchor_labeling.py` |
| PDG liên hàm | in repo | `solidity_cfg_dfg_builder.py`, `solidity_pdg_slicer.py` |
| Slicer | in repo | `solidity_pdg_slicer.py`, `anchor_slicing_integration.py`, `v11_repro.py`, slice drivers `pick_by_class/{slices_v2,expand_v1}/build_trainset_slices.py`, external scoring `u1/ext_eval_p1/run_ext.py` |
| Tokenizer | in repo | v7/v8/v9/v10/v10.1 code + vocab files |
| Contract view (C-view) | in repo | `u1/cview_v1/` (one sequence per contract) |
| Models + training | in repo | 3 architectures, trainers, MLM pretraining (`u1/pretrain_v1/`), run queues (`u1/slice_train/queue_*.sh`) |
Static import walk + path-loaded modules: nothing missing. Every file byte-identical to the working copy at push time (`SHA256SUMS.txt`). Not in repo: data, checkpoints, logs, `*.bak*`, `vocab_v8_952k_run.json` (mode 600, other user).

## Vocab building and train/val/test splitting
| Part | Files |
|---|---|
| Build vocab | v7 (952k corpus): `_buildVocab_root/buildVocab_v7_FINAL.py`, `VocabUpdater_v2.py`; v8: `bootstrap_fresh_vocab.py`, `run_952k_21features.py` → `vocab_v8_canonical.json`; v9: `build_vocab_v9.py`, `external_benchmarks/vocab_v9/`; v10/v10.1: `vocab_v10/tokenizer_v10.py` / `tokenizer_v10_1.py` (vocab writer inside), `vocab_v10/vocab_study*.py`, `vocab_cache.py` |
| Dedup + grouping | `dedup_and_group_split.py`, `near_duplicate_grouping.py`, `function_keys.py`, `u1/dhl_seal_dedup.py`, `u1/sealed_dhl2025/dhl_seal_dedup.py` |
| U1 fix pairs + family split (train/val/test/sealed) | `u1/build_pairs_v2.py`, `u1/build_pairs_v3_merge.py` (one split per family, leak audit), `u1/build_pairs_contract.py`, `u1/build_pair_rows_v2.py`, `u1/build_pair_slices.py`, `u1/build_pdg_edges.py`, `u1/build_pairs_headline.py` |
| CV folds | `u1/gd4/make_cv_folds.py`; slice trainer folds by `group` (`fold_of` in `u1/slice_train/train_slice.py`) |
| Older splits | `build_split_v9.py`, `build_indep_split.py`, `build_locked_split.py`, `build_sealed_test.py`, `build_dataset_v6.py`, `build_dataset_v12.py`, `u1/u10/build_u10.py`, `u1/u10/resplit_u10.py` (U10 superseded) |
| Current training set | `pick_by_class/build_pick_v1.py` → `make_trainset_v1.py`; exclusion lists are data (not in repo) |

## The three models (+ serving)
| Model | Code | Trainer |
|---|---|---|
| BiLSTM (`VulnLSTM`, attention pooling) | `FinalLSTM_Vulnerability_Enhanced_FIXED.py`; served g1 = `serving/gateway.py` (sha 58a17716, MLScanner) + `serving/model_architecture.py` | `train_model2_v6.py`, `tapt.py` |
| Bilinear attention + FFT + RoPE (`ThreeHeadBilinearFFTRoPEAttention`) | `ModelAdapted_BilinearAttention_FFT_RoPE_FINAL_v5_22.py`, `model_rope_commuting.py`, `test_rope_shift_invariance.py` | `compare_models.py`, `model_fixes_v9.py` |
| GraphBilinear QAQᵀ (`GraphBilinearVulnModel`; slice version `SliceQAQ` in `u1/slice_train/train_slice.py`) | `model_graph_bilinear.py`, `slice_graph_v9.py`, `graphbias_v2.py`, `test_model_graph_bilinear.py` | `cloud_train/train_cloud_v9.py` (+ `ensemble_v9.py`, `memguard.py`, `dry_*.py`, `verify_compact.py`), `u1/slice_train/train_slice.py` (current runs), `u1/pretrain_v1/pretrain_mlm.py` |

Checkpoints are not in the repo (see .gitignore).

## Flags used for the current runs
`PIPELINE_FIX_V3=1 PIPELINE_FIX_V4=1` (FIX_V4: FN_ENTRY keeps nested statements, MemberAccess data edges, require/assert control edges, brace reconstruction, string-aware normalize; default off = old behaviour byte-identical). Analyzer flags: see `ANALYZER_FLAGS` in `pick_by_class/slices_v2/build_trainset_slices.py`. `PYTHONHASHSEED=0`.

## Pinned files (do not edit)
`vocab_v10/role_infer.py` (sha256 prefix f823196e) and `vocab_v10/tokenizer_v10.py` (50614600). Changes go to the v10_1 files.

## Before running elsewhere
Several scripts hard-code the original machine's paths (dataset root `D = .../trainning/dataset`, `SOLC_BIN_DIR`, a solc shim dir, interpreter paths in comments). Set them to your checkout; solc binaries and the solc shim are not included. Requires Python 3, torch, nltk, tqdm, numpy, scikit-learn, py-solc-x.

## Also included (completeness pass)
| Part | Files |
|---|---|
| Original cleaning + vocab build (buildVocab root) | `_buildVocab_root/CleanSourceCodes.py`, `Clean_Formated2.py`, `buildVocab_v7_FINAL.py`, `requirements.txt` |
| Vocab v7 / v8 / v9 build | `vocab_v7_final.json`, `vocab_v8_canonical.json`, `VocabUpdater_v2.py`, `bootstrap_fresh_vocab.py`, `build_vocab_v9.py`, `external_benchmarks/vocab_v9/` (vocab_v9.json, base_emissions, MANIFEST, CHANGELOG, tests, tokenizer_v9.patch) |
| Vocab v10 | all scripts/notes of `vocab_v10/` (tokenizer_v10, v10_1, role_infer, role_infer_v101, load_tok, verify_data, test_v10, probe_v10, eval_v10_train, audit_v9_loss, keepnames_k10.json, README_v10), `NOTE_FOR_SESSIONS_vocab_v10_2026-12-06.md` |
| Analyzer / class definitions | `vulnerability_analyzer.py`, `secondAnalyzer.py`, `analyzer_rules_v4.py`, `main_anchor_COMPLETE.py`, `*_definition.py` (reentrancy, integeruo, timestamp, tod, tod_t6, dos, ctu v1–v4, txorigin, unusedreturn), `reentrancy_v2.py`, `dos_v2.py`, `acc_v2.py`, `tod_v2.py`, `tod_rw_analyzer.py`, `dos_slither.py`, `slither_anchor_features.py`, `slither_facts.py` |
| Older pipeline entry points | `solidity_analysis_pipeline*.py`, `optimal_slicing_integration.py`, `slicing_performance_comparison.py`, `config.py`, `train_gold_slices.py`, `model_agba.py`, `eval_token_v2_tfidf.py` |

Every project module imported by a file in this repo is present (checked by an import walk). Not included: `vocab_v8_952k_run.json` (another user's file, mode 600), all datasets, test/sealed sets, checkpoints, logs and `*.bak*` backups.

See `pick_by_class/research_pipeline_2026-12-07/HANDOFF_PIPELINE_RESEARCH.md` for the design notes and the ablation plan, and `pick_by_class/slices_v2/README.md` for the slice unit format.
