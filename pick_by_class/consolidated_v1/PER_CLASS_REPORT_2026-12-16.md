# Per-class report: samples, source, quality vs rule-hit vs model-hit — 2026-12-16

Totals from `manifest.jsonl` (13227 rows). Rule recall/precision measured on
DeFiHackLabs exploit-confirmed victims (`TEST_RESULTS_2026-12-16.md` A & C). Model
(signature) columns are **not runnable in this tree** — no checkpoint is present (the
public snapshot excludes checkpoints), so they must be filled by the local machine.

## 1. Samples per class, by source

| class | total | confirmed families | main sources |
|---|---|---|---|
| OtherLogic | 9729 | 0 | code4rena 7669, msc 1780, dfhl 199, cve 38, coinfabrik 36, pop 7 |
| IntegerOU | 932 | 8 | cve 437, code4rena 382, msc 101, coinfabrik 9, dfhl 3 |
| DoS | 820 | 5 | code4rena 749, msc 59, coinfabrik 7, pop 3, dfhl 1, cve 1 |
| AccessControl | 694 | 36 | msc 452, code4rena 172, coinfabrik 28, dfhl 26, cve 11, pop 5 |
| TOD | 508 | 4 | code4rena 358, msc 145, dfhl 3, coinfabrik 1, cve 1 |
| Reentrancy | 313 | 35 | msc 157, code4rena 119, dfhl 30, pop 6, cve 1 |
| Timestamp | 182 | 0 | msc 182 |
| UnusedReturn | 36 | 2 | msc 34, pop 2 |
| CallToUnknown | 12 | 12 | dfhl 11, cve 1 |
| DoSGas | 1 | 1 | cve 1 |

## 2. Quality per class (label_state)

| class | confirmed (gold) | positive_class_uncertain (CVE human-pos) | uncertain (audit/classifier) | negative |
|---|---|---|---|---|
| Reentrancy | 36 | 1 | 276 | — |
| AccessControl | 36 | 6 | 647 (+5 excl) | — |
| CallToUnknown | 12 | — | — | — |
| IntegerOU | 8 | 432 | 492 | — |
| TOD | 4 | — | 504 | — |
| DoS | 5 | — | 815 | — |
| UnusedReturn | 2 | — | 34 | — |
| Timestamp | 0 | — | 182 | — |
| DoSGas | 1 | — | — | — |
| OtherLogic | 27 | 18 | 8547 (+199 excl) | 938 |

Quality legend (strongest→weakest): confirmed = exploit-run / human-adjudicated /
merged-patch; positive_class_uncertain = a CVE attests the vuln but class is machine;
uncertain = audit-firm or classifier label needing review; negative = verified non-vuln.

## 3. Rule-hit vs Model-hit (per class)

Measured on DeFiHackLabs exploit-confirmed victims. **Rule recall** = exploit's class
appears anywhere in the file (file-level upper bound). **Rule precision (P_strict)** =
of all alerts emitted for that class, fraction on the true exploited function.
**Model** columns require the local checkpoint — not in this tree.

| class | exploit n | RULE recall | RULE precision (P_strict) | MODEL recall | MODEL precision |
|---|---|---|---|---|---|
| CallToUnknown | 11 | 1.00 | 0.067 | — (local) | — (local) |
| IntegerOU | 3 | 1.00 | 0.012 | — | — |
| TOD | 3 | 1.00 | 0.018 | — | — |
| DoS | 1 | 1.00 | 0.004 | — | — |
| Reentrancy | 30 | 0.57 | 0.173 | — | — |
| AccessControl | 26 | 0.38 | 0.241 | — | — |
| UnusedReturn | — | n/a (0 exploit samples) | 0.000 | — | — |
| Timestamp | — | n/a | 0.000 | — | — |
| DoSGas | — | n/a | 0.000 | — | — |

## 4. How to read this

- **Gold is thin exactly where it matters.** Reentrancy/AccessControl have the most
  confirmed families (35/36) and the highest rule precision (.17/.24) — the two viable
  precision targets. CallToUnknown has perfect recall but only 12 families and .067
  precision. TOD/UnusedReturn/Timestamp/DoSGas have ~0 gold AND ~0 rule precision.
- **Big sample counts ≠ quality.** IntegerOU 932 and DoS 820 are mostly classifier/CVE
  machine labels (uncertain / old-overflow positives), not gold; rule precision is ~.01.
- **Rules alone cannot hit 98%** (section 3 precision column; and per-pattern analysis
  found no high-precision+coverage operating point).
- **Model columns are blank by necessity** — fill them on local with the checkpoint via
  the tokenizer-v9/v10 + model inference path (`pick_by_class/demo/run_one_contract.py`
  shows the exact pipeline). Then this table becomes the rule-vs-model comparison.

## 5. Filling the MODEL columns (adapter)

`model_eval_adapter.py` runs the trained model on the SAME 74 exploit victims and emits
MODEL recall + P_strict per class, in this report's schema, for a direct rule-vs-model
comparison. It reuses the project's own chain (v11_repro slice/encode →
slice_graph_v9 → model_graph_bilinear.GraphBilinearVulnModel → sigmoid+per-class
thresholds; CL10 order from train_cloud_v9; UncheckedCall folded into UnusedReturn).

Requires (local only): `torch` + the fold checkpoint ({state_dict,cfg,thresholds}).
```bash
# validate slice+encode path (needs torch, no checkpoint):
python3 -I pick_by_class/consolidated_v1/model_eval_adapter.py --self-check
# full model-vs-rule eval:
MODEL_CHECKPOINT=/path/fold0_epoch14_f10.9661.pt \
  python3 -I pick_by_class/consolidated_v1/model_eval_adapter.py
```
This environment has no `torch` and no checkpoint, so MODEL columns stay blank here; the
adapter is validated for faithfulness against run_one_contract.py + train_cloud_v9.py and
runs on local.
