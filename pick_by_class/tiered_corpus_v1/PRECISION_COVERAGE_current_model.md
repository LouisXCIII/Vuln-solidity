# Precision-coverage (val only, family-level, raw logits)

checkpoints: best_graph_seed0.pt (9095c0e14f04)
val: val.jsonl.gz sha256 9b4a46936aa0, 35669 rows, 2237 families

| class | view | gold pos fam | gold neg fam | CP>=0.90 (thr / recall / alerts) | CP>=0.95 | CP>=0.98 |
|---|---|---|---|---|---|---|
| IntegerOU | gold_only (UNRELIABLE: <30 pos or 0 neg) | 2 | 0 | not reached | not reached | not reached |
| IntegerOU | gold_only_corpus (UNRELIABLE: <30 pos or 0 neg) | 2 | 0 | not reached | not reached | not reached |
| IntegerOU | all_labels_weak | 284 | 1953 | 9.39 / 0.208 / 61 | not reached | not reached |
| DoS | gold_only (UNRELIABLE: <30 pos or 0 neg) | 12 | 0 | not reached | not reached | not reached |
| DoS | gold_only_corpus (UNRELIABLE: <30 pos or 0 neg) | 12 | 0 | not reached | not reached | not reached |
| DoS | all_labels_weak | 117 | 2120 | not reached | not reached | not reached |
| Reentrancy | gold_only (UNRELIABLE: <30 pos or 0 neg) | 1 | 0 | not reached | not reached | not reached |
| Reentrancy | gold_only_corpus (UNRELIABLE: <30 pos or 0 neg) | 1 | 0 | not reached | not reached | not reached |
| Reentrancy | all_labels_weak | 35 | 2202 | not reached | not reached | not reached |
| CallToUnknown | gold_only (UNRELIABLE: <30 pos or 0 neg) | 0 | 1 | not reached | not reached | not reached |
| CallToUnknown | gold_only_corpus (UNRELIABLE: <30 pos or 0 neg) | 0 | 1 | not reached | not reached | not reached |
| CallToUnknown | all_labels_weak (UNRELIABLE: <30 pos or 0 neg) | 0 | 2237 | not reached | not reached | not reached |
| DoSGas | gold_only (UNRELIABLE: <30 pos or 0 neg) | 3 | 0 | not reached | not reached | not reached |
| DoSGas | gold_only_corpus (UNRELIABLE: <30 pos or 0 neg) | 3 | 0 | not reached | not reached | not reached |
| DoSGas | all_labels_weak | 187 | 2050 | not reached | not reached | not reached |
| UncheckedCall | gold_only (UNRELIABLE: <30 pos or 0 neg) | 0 | 0 | not reached | not reached | not reached |
| UncheckedCall | gold_only_corpus (UNRELIABLE: <30 pos or 0 neg) | 0 | 0 | not reached | not reached | not reached |
| UncheckedCall | all_labels_weak | 44 | 2193 | not reached | not reached | not reached |
| TOD | gold_only (UNRELIABLE: <30 pos or 0 neg) | 5 | 0 | not reached | not reached | not reached |
| TOD | gold_only_corpus (UNRELIABLE: <30 pos or 0 neg) | 5 | 0 | not reached | not reached | not reached |
| TOD | all_labels_weak (UNRELIABLE: <30 pos or 0 neg) | 11 | 2226 | not reached | not reached | not reached |
| Timestamp | gold_only (UNRELIABLE: <30 pos or 0 neg) | 1 | 0 | not reached | not reached | not reached |
| Timestamp | gold_only_corpus (UNRELIABLE: <30 pos or 0 neg) | 1 | 0 | not reached | not reached | not reached |
| Timestamp | all_labels_weak | 120 | 2117 | 5.18 / 0.325 / 39 | not reached | not reached |
| UnusedReturn | gold_only (UNRELIABLE: <30 pos or 0 neg) | 3 | 0 | not reached | not reached | not reached |
| UnusedReturn | gold_only_corpus (UNRELIABLE: <30 pos or 0 neg) | 3 | 0 | not reached | not reached | not reached |
| UnusedReturn | all_labels_weak | 463 | 1774 | not reached | not reached | not reached |
| AccessControl | gold_only (UNRELIABLE: <30 pos or 0 neg) | 3 | 0 | not reached | not reached | not reached |
| AccessControl | gold_only_corpus (UNRELIABLE: <30 pos or 0 neg) | 3 | 0 | not reached | not reached | not reached |
| AccessControl | all_labels_weak | 89 | 2148 | not reached | not reached | not reached |
