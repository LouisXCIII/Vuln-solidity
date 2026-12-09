# The production flag set, taken verbatim from pick_by_class/rules_v11/run_ext_smartbugs.sh.
# run_v14.sh exported only RULES_V10/RULES_V11 and the TOD v2 family therefore never loaded, which
# showed up as TOD L1 0.315 -> 0.022 (the old TOD_001..007 rules firing instead of TOD_T5/TOD_DEFI_*).
# Sourcing one file from now on so a measurement cannot be run with a different rule set by accident.
export SOLC_BIN_DIR=/home/deployer/Desktop/projectAI/tools/solc_env/solc_bin
export PIPELINE_FIX_V3=1 PIPELINE_FIX_V4=1 ANALYZER_RULES_V4=1
export RULES_REEN_V2=1 RULES_REEN_V2_BTIER=none REEN_P4_FIX=1
export RULES_TOD_V2=1 TOD_T401=1 TOD_G4_COLS=1
export RULES_ACC_V2=1 RULES_DOS_V2=1
export EMIT_SAFE_ANCHORS=0 AST_OK_COL=1
export RULES_V10=1 RULES_V11=1
export CUDA_VISIBLE_DEVICES= PYTHONHASHSEED=0
export RULES_PRUNE_V1=1   # GAS_GFB off: 1 TP / 993 FP over three benchmarks, below random on Salzano; see ROOTCAUSE_LEDGER G10
