# DAppSCAN-source label audit (automatic consistency checks, 2026-12-08)
Script `audit_dappscan_labels.py`; per-label table `labels_flat.tsv` (sha256 a699326a…); `SUMMARY.json`. No label changed. "Cue" = class-relevant syntax in the labelled lines (plausibility proxy, not correctness); "guard" = a mitigation pattern within 40 lines (nonReentrant, onlyOwner, require(success), SafeMath).
- 948 label files, 1,646 labels, 606/608 projects; only 948 of 21,452 .sol files carry a label (4.4%). Unlabelled files are NOT verified clean.
- 689/1,646 labels (42%) are style/informational SWCs (135 code-with-no-effects 291, 102 compiler 115, 103 pragma 105, 131 unused var 51, 108, 119, 123, 111, 110, 118).
- 957 security-type labels. Cue present / guard present: Reentrancy SWC-107 69/138 cue, 20/138 guarded; UncheckedCall SWC-104 54/116 cue; TOD SWC-114 42/86; DoS SWC-113 17/30; CallToUnknown SWC-112 3/12; AccessControl SWC-105 24/42 cue, 16/42 guarded; IntegerOU SWC-101 146/204 cue, 86/204 SafeMath/unchecked nearby; DoSGas SWC-128 93/103; Timestamp SWC-116 54/65; SWC-120 20/23; tx.origin SWC-115 7/8.
- Function name not found at the labelled lines: 101 26, 104 14, 107 6, 114 7, 128 9 (code version may differ from the audited commit). 66 duplicate (file, function, SWC) entries.
- Pragma of labelled files: <0.8 1,123, >=0.8 509.
- Earlier manual checks in this project (pick_by_class/PLAN_DATASET.md, HANDOFF.md): Reentrancy 0/8 plausible; SWC-104 on SafeERC20 with require(success); SWC-128 on owner-bounded loops; SWC-105/106 on onlyOwner functions.
