# ext_datasets_v1 - datasets downloaded from reputable sources (2026-12-15)

Data lives OUTSIDE the repository in /home/user/datasets_ext/ (third-party licences, untrusted input: read only with
`python3 -I`). `manifest.json` holds the SHA-256 of every downloaded file and the counts below. Network hosts added to
the personal environment with the user's approval: api.etherscan.io, eth.blockscout.com, zenodo.org, huggingface.co.

| dataset | source | licence | label provenance | size / content | CL10 positives (project maps) |
|---|---|---|---|---|---|
| msc-smart-contract-auditing/vulnerable-functions-base | Hugging Face | MIT | vulnerable functions from audit reports of 5 firms (Codehawks, ConsenSys, Cyfrin, Sherlock, Trust Security): title, severity, description, recommendation | 1,972 vulnerable + 938 "verified" functions | DHL_RX on the finding title: AccessControl 67, DoS 43, Reentrancy 39, IntegerOU 39, TOD 35, Timestamp 17, UncheckedCall 8, CallToUnknown 2, OtherLogic 1,722 |
| CVE Smart Contracts (Salzer & di Angelo, TU Wien), Zenodo 22172881, 2026-08-14 | Zenodo | CC-BY-4.0 data / MIT code | CVE claims matched to deployed artifacts (validated correspondence), labels in CWE / SWC / Iuliano-DiNucci-2026, REVIEWED function-level locations; the claims themselves are not re-verified | 491 contracts, 503 function locations, Etherscan sources + runtime bytecode | SWC map: IntegerOU 437, Timestamp 10, AccessControl 2, CallToUnknown 1, Reentrancy 1, DoS 1, DoSGas 1, other 39 |
| Smart Contract Security Audit Findings Corpus (Nguyen), Zenodo 24210917 | Zenodo | CC-BY-4.0 | classified Code4rena findings (metadata, no code) | 1.4 MB parquet | not mapped yet |

Rejected after reading the cards: tool-labelled sets (slither-audited-*: weak labels, NO-GO), LLM-augmented
(audits-with-reasons; Zenodo 14262663 LLM-generated DoS contracts), aggregators that bundle SmartBugs-curated (protected
scoring set: pranay5255/smart-contract-vulnerability-benchmarks), unlabelled Kaggle-style sets of unknown origin.

Before any use - the dataset machine's job, not done here:
1. Deduplicate against `pick_by_class/out/hashes_v1.tsv` and every PROTECTED set (pairs_v3 val/test/sealed, sealed_test_v2,
   SCRUBD, Salzano, SmartBugs-curated, handlabel_slices*, independent_test, DHL >= 2025). Audit-contest code (Sherlock,
   Codehawks) may overlap trainset sources (`sherlock` positives) and pairs_v3.
2. msc titles mapped by DHL_RX are a CLASS hint, not mechanism gold: 1,722 of 1,972 fall outside CL10; the in-CL10 rows
   should go through the agent-gold gate like any other label source.
3. CVE Smart Contracts overlaps cve_v1 (same CVE universe); its value is the REVIEWED function locations - a cleaner
   T2-CVE gold. Its IntegerOU labels use the CVE ("can wrap") notion, not the project's "exploitable" definition.
