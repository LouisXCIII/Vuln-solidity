# Zellic D2 sample: 2,000 contracts, seed 20261215

The source files are not in this repo. This folder holds what is needed to fetch the exact same sample again and check it byte for byte.

- Source: `huggingface.co/datasets/Zellic/smart-contract-fiesta`, revision `main`, listed on 2026-12-15 (48,087 contract dirs).
- Selection: `keys = sorted(listing); random.Random(20261215).shuffle(keys); keys[:2000]`.
- `zellic_d2_manifest.json`: the 2,000 keys in sample order, each with its files and byte sizes, plus `manifest_sha256` and `content_sha256`.
- `sample_2000_file_hashes.tsv`: `<id>/<file>  size  sha256` for all 4,223 files.
- `fetch_verify.py`: downloads with one request at a time, honours Retry-After, otherwise uses backoff with jitter (at most 6 tries per file), and resumes from where it stopped. It then verifies every file.

```
python3 -I fetch_verify.py OUT_DIR             # download and verify
python3 -I fetch_verify.py OUT_DIR --verify    # verify only
```

The script prints `FULL 2000` only when every file matches and `content_sha256` matches. Otherwise it prints `PARTIAL` with the missing IDs. Never replace a missing ID with another contract.

Notes:
- The first download hit HTTP 429 on 36 IDs. All 36 were fetched again without errors. The cloud copy verifies as `FULL 2000`.
- 9 of the 2,000 are Vyper (`main.vy`). The Solidity denominator is 1,991.
- 9 `contract.json` files have a source named `main` with no `.sol` extension. Rename it to `main.sol` when you expand them.
- Not yet checked for overlap with hashes_v1.tsv or the protected sets. Use it for counting only, not for gate or holdout, until the formal machine has done that check.
- This folder contains no labels.
