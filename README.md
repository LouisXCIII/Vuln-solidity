# Solidity vulnerability detection pipeline (code snapshot 2026-12-07)

Pipeline: `.sol` → cleaning → compile (solc) → AST → **anchor** → **inter-procedural PDG** → **slicer** → **tokenizer** → model.
Files keep the project layout so the original imports and relative paths work unchanged. Code is byte-identical to the
working copy (hashes in `SHA256SUMS.txt`). No datasets, test sets or checkpoints are included.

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

## Flags used for the current runs
`PIPELINE_FIX_V3=1 PIPELINE_FIX_V4=1` (FIX_V4: FN_ENTRY keeps nested statements, MemberAccess data edges, require/assert control edges, brace reconstruction, string-aware normalize; default off = old behaviour byte-identical). Analyzer flags: see `ANALYZER_FLAGS` in `pick_by_class/slices_v2/build_trainset_slices.py`. `PYTHONHASHSEED=0`.

## Pinned files (do not edit)
`vocab_v10/role_infer.py` (sha256 prefix f823196e) and `vocab_v10/tokenizer_v10.py` (50614600). Changes go to the v10_1 files.

## Before running elsewhere
Several scripts hard-code the original machine's paths (dataset root `D = .../trainning/dataset`, `SOLC_BIN_DIR`, a solc shim dir, interpreter paths in comments). Set them to your checkout; solc binaries and the solc shim are not included. Requires Python 3, torch, nltk, tqdm, numpy, scikit-learn, py-solc-x.

See `pick_by_class/research_pipeline_2026-12-07/HANDOFF_PIPELINE_RESEARCH.md` for the design notes and the ablation plan, and `pick_by_class/slices_v2/README.md` for the slice unit format.
