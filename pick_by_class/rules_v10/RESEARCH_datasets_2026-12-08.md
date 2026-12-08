# RESEARCH: datasets for measuring the rule set (2026-12-08)

Purpose. `rules_v11/README.md §4` concluded that no 99 % claim is defensible on our current labels, for three reasons: two classes have
too few positives to measure, four have mechanism-mismatched labels, and the negative pool is asserted rather than verified. Two of those
three are **dataset problems**, not rule problems. This file is the survey of what labelled Solidity data actually exists, how trustworthy
each set is, and which of our ten classes each one can and cannot settle.

Everything below was read from the **primary PDF** this session unless marked **[unverified]**. Companion files:
`RESEARCH_tools_2026-12-08.md` (rules for AccessControl / TOD / DoS / Reentrancy), `RESEARCH_tools_part2_2026-12-08.md` (the other five
classes and the veto method).

---

## 0. What we actually need from a dataset, in numbers

Three different jobs, three different requirements. Conflating them is why the current measurement is stuck.

| Job | Requirement | Why |
|---|---|---|
| **Anchor recall (L1/L3)** | Line-level or function-level span annotations. Label *quality* matters less than span *presence*; class can even be wrong (that is L2). | The analyzer is a rule engine and does not learn, so train contamination cannot bias it — see `RESULTS_anchor_sbcurated_2026-12-08.md`. |
| **Likelihood ratio / lift** | A large, same-distribution **negative pool**. It does not have to be verified: contamination biases lift *downward*, so lift is a valid lower bound. | `rules_v11/rule_lift.py`. This is also the per-LF quantity the label model needs. |
| **Precision LCB95 ≥ 0.99** | **≥ 299 clean, independent observations in one bucket**, human-verified. | `cp_lower(299,299) = 0.9900`; `cp_lower(67,67) = 0.9563`; `cp_lower(18,18) = 0.8467`; `cp_lower(10,10) = 0.7411`. No sample size, no claim — this is arithmetic, not opinion. |

"Independent" means one per family/group, not one per clone or slice (`HANDOFF.md §2`, and the NO-GO list in
`RULES_WEAK_LABELS_99_PLAN §9`). So the 299 bar is in *deduplicated groups*, which is much harder than 299 files.

---

## 1. The field-level picture: how much labelled Solidity exists at all

Iuliano et al., *Smart Contract Vulnerabilities, Tools, and Benchmarks: an Updated Systematic Literature Review* (arXiv 2412.01719) did
the census we need. They collected **133 benchmarks** used in the literature; **77 are public and accessible**; of those 47 are
real-world, 5 synthetic, 8 both, 17 undocumented. 76 contain Solidity source, 18 bytecode only, 10 both.

They then pooled and deduplicated everything public: **130,974 contracts → 111,223 unique** (dedup by stripping spaces, tabs and comments,
then hashing) → 99,894 with a pragma. The version distribution of the entire public benchmark ecosystem (their Table 16):

| Pragma | 0.3.x | 0.4.x | 0.5.x | 0.6.x | 0.7.x | 0.8.x | Total |
|---|---:|---:|---:|---:|---:|---:|---:|
| Contracts | 8 | **83,631** | 10,338 | 5,580 | 325 | **12** | 99,894 |
| % | 0.01 | **83.72** | 10.35 | 5.58 | 0.33 | **0.01** | 100 |

**Twelve contracts in the whole public benchmark ecosystem are 0.8.x.** Our corpus being almost all 0.4.x is therefore not a flaw of our
dataset — it is the field, and nobody has a 0.8.x benchmark. That also means the era split in `_common_v11.py` (`ge08` / `lt08`) cannot
be balanced from public data; the only sources with modern code are the two audit-report sets in §2 (DAppSCAN 240 projects at 0.8+,
FORGE 3,791 at 0.8+).

**How many labelled positives exist per class.** They mapped 11,695 deduplicated labelled contracts onto their own taxonomy (their
Table 17). Translated to our CL10:

| Our class | Their code(s) | Labelled contracts available |
|---|---|---:|
| IntegerOU | 6A Integer over-/underflow | **5,218** |
| Timestamp | 2A1 Timestamp dep. 1,623 + 2A2 Block number dep. 367 + 2C Bad randomness 273 | **2,263** |
| Reentrancy | 1A1 | **1,491** |
| UnusedReturn / UncheckedCall | 3A Unchecked low-level call/send 1,310 + 3B1 Mishandled OOG 10 | **1,320** |
| AccessControl | 5A1 tx.origin 109 + 5B 51 + 5B1 Unprotected selfdestruct 46 + 5B2 Unauthorized Ether withdrawal 46 | **252** |
| DoS / DoSGas | 4I DoS block gas limit 88 + 4D High-gas function type 46 | **134** |
| TOD | 2B Transaction-ordering dep. 97 + 2B1 36 | **133** |
| (OtherLogic) | 7I Missing logic | 22 |

**This is the direct answer to the 99 % question.** Four classes — IntegerOU, Timestamp, Reentrancy, UnusedReturn — have enough public
labelled positives to clear the 299 bar *in principle*. AccessControl at 252 is just short. **TOD (133) and DoSGas (134) are the two
classes where no public data reaches 299**, which is independent confirmation of step 4 of the plan: those belong in the anchor-only tier,
not the headline taxonomy. And note the 299 bar is in *deduplicated groups* — these counts are contracts, so expect a further loss.

Two more findings from the same paper worth recording:

- Only **25 of 156 vulnerability types (≈13–16 %)** occur more than 10 times in any benchmark; 82 of the remaining 131 are covered by no
  tool at all. "Benchmarks focus on well-known, easily reproducible vulnerabilities… potentially inflating the performance metrics of
  tools."
- The most-used dataset in the literature is **SmartBugs-wild**, which has no human labels at all.
- Replication package with the full 133-benchmark table, links and taxonomy mapping: **https://github.com/GerardoIuliano/SLR-Ethereum**.
  This is the single most useful starting point and should be ingested before chasing individual papers.

---

## 2. Dataset-by-dataset, with label quality graded

Grades: **A** = human/auditor annotated with a code location; **B** = human annotated at file or function level; **C** = tool-generated or
tool-consensus labels; **D** = LLM-generated labels; **E** = synthetically injected.

| Dataset | Size | Labels | Granularity | Era | Grade | What it can settle for us |
|---|---|---|---|---|:--:|---|
| **DAppSCAN-SOURCE** (Zheng et al., TSE 50(6) 2024, arXiv 2305.08456) | 608 audit reports, 682 DApps, **39,904 Solidity files**, 1,618 SWC weaknesses. Avg 58 files and 7,885 LoC per DApp | Auditors' findings, re-checked by a management team | **`function` + `lineNumber` JSON fields**; lineNumber may span several lines or a whole file | 104 / 123 / 164 / 48 / **240** projects at 0.4+/0.5+/0.6+/0.7+/**0.8+** | **A** | **The best fit for us.** SWC-typed, line-level, human, and the only real source of modern code. Per-SWC counts in §3. |
| **FORGE** (ICSE'26, arXiv 2506.18795) | 6,454 audit reports, 6,579 DApp projects, **81,390 Solidity files, 27,497 findings**, 296 CWE categories, avg 2,575 LoC/project | **LLM** (Llama3:70b-instruct-q8_0) extraction + CWE classification of auditor findings | `location` field per finding | **3,791 projects at 0.8+ (59.0 %)**, 270 at 0.4+ | **D** | Largest and most modern by far, but the classification is model-generated: k-α 0.87 against human experts on a **96-sample** check. Usable as a **recall / anchor-coverage** set and as a prevalence pool; not usable as the basis of a precision claim. |
| **SAST "How far are we"** (Li et al., FSE'24, arXiv 2404.18186) | **788 contract files, 10,394 function-level vulnerabilities**, 45-type taxonomy, built from 5 datasets deduplicated by MD5. Arithmetic alone has 1,651 samples | Human, consolidated | **Function-level** | mixed | **B** | Densest function-level ground truth in existence. Already cited in part 1 §1a for its 30.3 % AC figure. Artifact page exists (sites.google.com/view/sc-sast-study-fse2024); **download not verified this session** — check before planning on it. |
| **SmartBugs-curated** | 143 contracts, 208 labelled vulnerabilities (per the SWC-120 paper), DASP categories | Human | Line-level | all 0.4.x | **A** | Already used; **burned for the nine inspected misses** (part 2 §7). Too small for any precision claim: 67 positives → LCB ceiling 0.956. |
| **Salzano 2025** | 2,182 rows, 3,372 line annotations, 4 partitions, 648 `no` contracts | Human | Line-level | 0.4.x–0.5.x | **A** | Already used; run finishing now. The `zeus_vulnerable` partition is deliberately uninspected and is our confirmation set. |
| **SmartBugs-Wild** | **47,398** unique Etherscan contracts | **None** | — | mostly 0.4.x | — | The field's most-used set, and correctly so *as a negative / prevalence pool*. This is the right denominator for lift, and the honest substitute for our asserted OtherLogic pool. |
| **BadRandomness SWC-120** (arXiv 2601.09836) | 1,752 vulnerable contracts + 6 SAFE, from SmartBugs-Wild; 4 risk tiers | **58 regexes**, validated against human/registry truth on only **32 contracts** | Contract-level + function-level validation of the *mitigation* | 0.4.x-dominated (SmartBugs-Wild) | **C** | Excellent **pattern corpus** for the G1–G9 randomness groups (part 2 §2b TS-T1) and for the 4-tier feature. Its "Slither 0 % recall" result is recall against regex labels, so do not quote it as a precision baseline. Derived from SmartBugs-Wild → **check overlap with our rows first**. |
| **ScrawlD** (arXiv 2202.11409) | 6,780 contracts from 46K Etherscan | **5-tool majority vote**, explicitly **no manual validation** | Contract-level | 0.4.x | **C** | Not usable for precision — majority voting across tools whose individual precision is ~0.03–0.22 produces labels with unknown error. Usable only as a weak LF to feed the label model, never as ground truth. |
| **Web3Bugs** (Zhang et al., ICSE'23) | **516 real vulnerabilities, 2021–2022**, focus on machine-unauditable bugs | Human, from contest/audit findings | Report-level | modern | **A/B** | Mostly *out of scope by construction*: the paper's subject is bugs static analysis cannot find. Valuable as a **negative control**: rules that fire on these are almost certainly firing on nothing real. [partially unverified — read via secondary summaries] |
| **RNVulDet** | 34 known-vulnerable + 214 audited-safe | Human/audit | Contract-level | — | **A** | Tiny but its **214 audited-safe** contracts are a *verified* negative pool for randomness — rare and directly useful for `RAND_001`. [unverified — known only through the SWC-120 paper] |
| **SolidiFI / MuSe / SCAnoGenerator** | injection tools | synthetic | injected sites | — | **E** | **Forbidden by our own rules** (`HANDOFF.md §5` bans SolidiFI, HuangGai, injected12). The SLR adds the empirical reason: "we found no empirical evaluations comparing the detection performance of tools on synthetic versus real-world vulnerabilities", and in their own prior work Slither failed to detect MuSe-injected bugs. Synthetic performance does not transfer. |

---

## 3. Per-class plan: which dataset settles which class

DAppSCAN's per-SWC counts (its Table 4, D1 = DAppSCAN-SOURCE, D2 = DAppSCAN-BYTECODE) map onto our classes almost one-to-one, which is
why it is the priority ingest:

| Our class | SWC in DAppSCAN | # in D1 | # in D2 |
|---|---|---:|---:|
| IntegerOU | 101 Integer Overflow and Underflow | 203 | 123 |
| Reentrancy | 107 Reentrancy | 138 | 86 |
| UnusedReturn / UncheckedCall | 104 Unchecked Call Return Value | 118 | **201** |
| DoS + DoSGas | 128 DoS With Block Gas Limit 103, 113 DoS with Failed Call 29, 126 Insufficient Gas Griefing 9 | **141** | 57 |
| TOD | 114 Transaction Order Dependence | **87** | 47 |
| Timestamp | 116 Block values as a proxy for time 48, 120 Weak Sources of Randomness 23 | **71** | 8 |
| AccessControl | 105 Unprotected Ether Withdrawal 42, 112 Delegatecall to Untrusted Callee 12, 124 **Write to Arbitrary Storage Location** 9, 115 tx.origin 8, 106 Unprotected SELFDESTRUCT 3 | **74** | 27 |
| CallToUnknown | 112 Delegatecall to Untrusted Callee (partial) | 12 | 10 |

Three things to notice.

1. **TOD gets 87 human line-level cases from DAppSCAN alone**, against the 5 in SmartBugs-curated. TOD is our worst-measured class
   (`RULES_TOD.md`: 155 of 399 positives are Erebus MEV-involvement rows, i.e. the wrong mechanism). 87 clean, mechanism-correct,
   auditor-confirmed TOD cases would let us re-derive the TOD rules from scratch instead of patching labels.
2. **SWC-124 Write to Arbitrary Storage Location has 9 cases.** That is exactly the shape of our `arbitrary_location_write_simple` miss,
   and `parity_wallet_bug_2` / the wallet cases sit under SWC-105/106. So the five AccessControl misses have a data source that is *not*
   the benchmark we already inspected — which is the only legitimate way to work on them (part 2 §7).
3. **Pooling across sources is how the 299 bar gets cleared.** For UnusedReturn: SmartBugs-curated 67 + DAppSCAN D1 118 + Salzano's
   `unchecked_low_calls` rows + the SLR pool's 1,310 → comfortably past 299 after deduplication. This class already measures L1 = 1.000
   and `EXC_006` at LCB95 0.750 on n = 17; it is the one class where an honest "precision ≥ 0.99 at published coverage" claim is within
   reach this quarter.

---

## 4. Contamination and deduplication — the part that will bite

The whole plan is worthless if the measurement set overlaps the training set. Three concrete hazards:

1. **Both DAppSCAN and FORGE are built from audit reports of real DApps, and our `expand_v1` rows came from the same public ecosystem.**
   Before any number is quoted, run the exclusion check against `trainset_MUST_EXCLUDE_v1.tsv`, `exclusions_v1_1.tsv`,
   `exclusions_evalfamily_v1.tsv` and `exclusions_tokid_v1.tsv`, plus the 1,313 `HOLD_reserved_overlap_v1` rows.
2. **The SWC-120 and ScrawlD sets are both derived from SmartBugs-Wild / Etherscan**, which is the most-used dataset in the field and
   therefore the most likely to overlap ours.
3. **Dedup must be semantic, not by path.** Use the SLR's own method — strip whitespace and comments, then hash — which turned 130,974
   contracts into 111,223 unique (a 15 % duplicate rate), and the FSE'24 method (MD5 across all five source datasets). Our own
   near-duplicate `group` key already exists for this; note that `measure_rules.py:83` splits on `family`, not `group`, so every `hold`
   column in `RULES_*.md` currently has near-duplicates of dev contracts present. `preflight.py` counts how many groups straddle.

The exclusion list in `HANDOFF.md §5` stays in force: pairs_v3 val/test/sealed, SCRUBD, `handlabel_slices*`, `independent_test`,
`sealed_test*`, DeFiHackLabs 2025+, and the synthetic sets. **Nothing in this file may enter the training set.** Salzano and
SmartBugs-curated are permitted as numbers-only check sets (`RULES_Reentrancy.md §6.2`); the new sets in §2 should be treated the same
way — read-only, for measurement.

---

## 5. Independent evidence that the label model is the right move

Two measurements found while surveying, both on large human-labelled sets, both saying the same thing as our synthetic validation
(OR precision 0.292 vs posterior 0.953):

- **FSE'24, 788 files / 10,394 function-level vulnerabilities**: the best single tool (an anonymised commercial "CSA") scores recall
  72.00 %, **precision 3.35 %**, F1 6.40 %; Slither recall 36.18 %, **precision 1.23 %**, F1 2.38 %. Taking the **majority vote across
  tools raises precision to 36.10 %** (717/1,986) and F1 to 11.58 %, at the cost of recall falling to 6.90 %. Per category, tools detect
  Access Control 30.31 % and Reentrancy 28.03 %, but Arithmetic only 7.05 %, Cryptographic 12.50 %, Storage & Memory 1.88 %, DoS 16.23 %.
- **FORGE, 27,497 audit findings, 13 tools**: Slither P 9.03 % / R 21.19 %; Semgrep P 13.73 % / R 28.81 %; SmartCheck P 10.26 %;
  Solhint P 14.07 %; and every symbolic-execution tool (Mythril, Manticore, Maian, Honeybadger) scores **P = 0.00 %, R = 0.00 %** —
  they time out on real contracts. (Recall here is not comparable to ours: the denominator includes business-logic bugs no static tool
  could find. Precision is the comparable figure.)

So: single-rule precision around 0.01–0.14 on real audit findings is the state of the practice, and **aggregation is worth roughly a
10× precision improvement** — 3.35 % → 36.10 % by plain majority vote. A Dawid-Skene posterior should beat plain majority voting, since
it weights each rule by its own estimated `a_j` and `b_j` instead of counting votes equally. That is exactly what `label_model.py`
measures, and it is the strongest external argument for replacing the OR-vote in `label_unified_v9`.

---

## 6. Recommended order of work

1. **Ingest the SLR replication package** (`GerardoIuliano/SLR-Ethereum`) — it is the index to the other 77 public benchmarks and costs
   nothing to read. Do this before chasing any individual dataset.
2. **Ingest DAppSCAN-SOURCE.** Human, line-level, SWC-typed, maps 1:1 onto CL10, and is the only set with meaningful 0.8+ coverage.
   Write a `--bench-kind dappscan` adapter for `rules_v11/ext_measure.py` — the existing `CAT2CLS` becomes an SWC→class map, and the
   `function` + `lineNumber` fields feed the same `ann[(start,end)]` span structure the SmartBugs and Salzano adapters already use.
   Expected first results: TOD anchor recall on 87 clean cases, and the SWC-124 / 105 / 106 AccessControl shapes on data we have not
   looked at.
3. **Add SmartBugs-Wild as the lift denominator**, replacing the asserted OtherLogic pool for the `rule_lift.py` fpr column. This removes
   the single weakest assumption in the current measurement — that "no finding" means "no vulnerability", which
   `RULES_WEAK_LABELS_99_PLAN §9` already lists as NO-GO.
4. **Then FORGE**, for anchor coverage on modern (0.8+) code only. Never for a precision number.
5. **Check the FSE'24 artifact is downloadable.** If it is, it is the densest function-level ground truth available and the natural home
   for a per-class P/R/F1 table with CIs.
6. Leave ScrawlD, and the SWC-120 set's labels, as weak LFs into the label model rather than as ground truth.

## 7. What still cannot be fixed by more data

- **TOD and DoSGas** stay under-powered: 133 and 134 labelled contracts across the entire public ecosystem, before deduplication. No
  dataset decision changes that; the taxonomy decision in step 4 does.
- **CallToUnknown** has no category in any dataset surveyed here — DAppSCAN's nearest is SWC-112 Delegatecall to Untrusted Callee (12
  cases), and DASP folds the rest into unchecked low-level calls. Confirmed as anchor-only.
- **The 0.8.x era.** Twelve contracts in 99,894. Only the two audit-report sets have modern code, and one of them is LLM-labelled. An
  era-split claim for `>= 0.8` will rest on DAppSCAN's 240 projects and nothing else.
- **Business-logic / machine-unauditable bugs** (Web3Bugs' 516 cases, FORGE's enormous FN counts) are outside what any anchor rule can
  reach, and should be excluded from the denominator of any recall claim we publish rather than silently depressing it.

## Sources

Primary (full PDF read this session):
- Iuliano, G. et al. — *Smart Contract Vulnerabilities, Tools, and Benchmarks: an Updated Systematic Literature Review*, arXiv:2412.01719. Replication package: https://github.com/GerardoIuliano/SLR-Ethereum
- Zheng, Z. et al. — *DAppSCAN: Building Large-Scale Datasets for Smart Contract Weaknesses in DApp Projects*, IEEE TSE 50(6), June 2024, arXiv:2305.08456
- *FORGE: An LLM-driven Framework for Large-Scale Smart Contract Vulnerability Dataset Construction*, ICSE'26, arXiv:2506.18795
- Li, K. et al. — *Static Application Security Testing (SAST) Tools for Smart Contracts: How Far Are We?*, FSE'24, arXiv:2404.18186, doi 10.1145/3660772
- Rezaei, H., Taheri, R., Palmieri, F. — *A Risk-Stratified Benchmark Dataset for Bad Randomness (SWC-120)*, arXiv:2601.09836

Secondary only — marked [unverified] above:
- Yashavant, Kumar, Karkare — *ScrawlD: A Dataset of Real World Ethereum Smart Contracts Labelled with Vulnerabilities*, arXiv:2202.11409 (size and 5-tool-vote method from search summaries and the FORGE related-work section)
- Zhang et al. — *Web3Bugs* / *Demystifying Exploitable Bugs in Smart Contracts*, ICSE'23 (516 bugs, 2021–2022)
- RNVulDet (34 vulnerable + 214 audited-safe) — known only through arXiv:2601.09836

Internal: `pick_by_class/rules_v11/{README.md,RESULTS_anchor_sbcurated_2026-12-08.md,_common_v11.py,ext_measure.py,preflight.py}`,
`pick_by_class/HANDOFF.md §2 §5`, `RULES_WEAK_LABELS_99_PLAN §9`, `pick_by_class/rules_v10/RULES_{TOD,Reentrancy}.md`.
