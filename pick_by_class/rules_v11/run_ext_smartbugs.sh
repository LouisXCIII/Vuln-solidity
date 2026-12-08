#!/bin/sh
# Production analyzer flags, copied from rules_v10/measure_rules.py FLAGS_V9 plus the two FIX flags the current runs use
# (README.md "Flags used for the current runs"). Run from the dataset root.
exec env \
  PIPELINE_FIX_V3=1 PIPELINE_FIX_V4=1 \
  ANALYZER_RULES_V4=1 RULES_REEN_V2=1 RULES_REEN_V2_BTIER=none RULES_TOD_V2=1 RULES_ACC_V2=1 RULES_DOS_V2=1 \
  EMIT_SAFE_ANCHORS=0 REEN_P4_FIX=1 TOD_T401=1 TOD_G4_COLS=1 AST_OK_COL=1 \
  SOLC_BIN_DIR="${SOLC_BIN_DIR:-$HOME/.solcx}" CUDA_VISIBLE_DEVICES= PYTHONHASHSEED=0 \
  python3 -I pick_by_class/rules_v11/ext_measure.py "$@"
