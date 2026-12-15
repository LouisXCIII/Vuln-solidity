# PREREG Zellic D2 intake — rules for using the 2,000-contract Zellic sample (written 2026-12-16, BEFORE any use beyond counting)

Status: frozen before the sample is used for any pool, label, model scoring or evaluation; changes only by dated addendum.

## 1. The sample
- Source: huggingface.co/datasets/Zellic/smart-contract-fiesta, revision main, listed 2026-12-15 (48,087 contract dirs); selection
  keys = sorted(listing); Random(20261215).shuffle; [:2000] (cloud commit 7a2b9df, ext_datasets_v1/zellic_d2).
- Local copy external_benchmarks/zellic_d2/files/ (gitignored; third-party sources, LICENCE UNVERIFIED — never committed or shared),
  fetched with the package's fetch_verify.py and verified FULL 2000 (4,223 files, content_sha256 match, 0 bad files) on 2026-12-16.
- 1,991 Solidity contracts (9 Vyper excluded), 91% pragma 0.8 (0.7 61, 0.6 60, 0.5 26, 0.4 21). No labels.

## 2. Exclusions (formal dedup by the formal session, pick_by_class/formal_check_mutation_v2/: check_external_pool.py,
zellic_fn_hits.py; RESULT_zellic_d2_dedup.json, zellic_d2_fn_hits.tsv, local)
- Contract level: the one contract matching a sealed_test_v2 contract_norm hash (a Math library) is dropped whole.
- Function level (as for the trainset; contract-level dropping is not usable: 1,899 contracts share boilerplate library functions
  with a protected set): every function listed in zellic_d2_fn_hits.tsv whose sets include pairs_v3_* / gate98_t2 / dhl_2025 is
  dropped from every pool, label and evaluation use (32,178 functions); functions hitting trainset_v1 only are dropped from
  evaluation use and allowed in unlabelled pools.
- Recorded gap: the sealed_test_v2 function_key kind is unchecked (its keep_words input is not readable on this machine); the seal
  owner's check is pending. Until then D2 is NOT used as a protected-grade holdout.
- Usable after exclusions: ~93k functions (modern era).

## 3. Allowed uses (each needs its own dated addendum or prereg before it is run)
1. Unlabelled real-world pool: score AGENT_LABEL / mutation models and the rules on it; report score distributions and the top-k for
   a blind agent-rated precision@k kit (decoy-mixed, as prevalence_v2).
2. Source of candidate functions for later agent-label waves (wave-3 Reentrancy first; AC kits with contract names; CTU with callers).
   A D2 contract is its own family; ≤ 3 functions per contract per class.
3. Not allowed: training on D2 items that are later evaluated; using D2 as the final protected evaluation.
