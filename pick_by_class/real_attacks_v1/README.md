# real_attacks_v1: real incidents before 2025, split before anyone read the code (2026-12-22)

Purpose: measure how many REAL attacks the rules catch, and show rule authors why they stay silent. Not a precision set.

Sources: DeFiHackLabs @ e2bcc1b and pcaversaccio/reentrancy-attacks, through the Zenodo dataset 24147654 v3.3 (CC BY 4.0), which links each
victim address to a file in tintinweb/smart-contract-sanctuary-*. CVE list: CVEProject/cvelistV5. Contract code is not copied here (43 of the
128 linked contracts have no licence); `split.jsonl` holds repository path, commit and sha256.

| | incidents | families |
|---|---:|---:|
| before 2025, any source | 608 | |
| victim source in the mirrors | 121 | 111 |
| dev (71 read) | 71 | 63 |
| held (code NOT read, no rule run) | 50 | 48 |

Rules kept: incidents from 2025 on are dropped on the raw line before parsing (project never-read list). SmartBugs Curated addresses were
checked by address: none. Families = same project, same address or shared function bodies. Incidents already read by another rule thread, and
those in sanctuary folders the CTU/AC thread had read, went to dev; the ones the Timestamp/Reentrancy thread holds back stayed in held; the
rest was split by hash.

Held compiles file by file at 66 of 126 files; many of its addresses are several files of one source and must be compiled together first.

Leak to report beside any held recall figure (told by the CTU/AC thread, 2026-12-22): its bulk scans ran the CTU/AC rules (v14 and an
early v15) over 14 held files without filtering by address. None gave an alert and none was opened: tecraspace, umbrella-network,
rari-capital-fei-protocol, inversefinance, jay, dexible, revertfinance, paraspace-nft, mimspell, uwerx, zunamiprotocol, orbitchain,
socketgateway, gain. Measure held only once all rule threads are frozen.

HELD: do not open those files, PoCs or write-ups while changing rules. Only compilation was run on them. Use once, for recall of RULES.
Not usable to score the model: the trainset takes DeFiHackLabs before 2025 as positives. Rules v10/v11 were studied on pre-2025 incidents too,
so held is not clean for them.

## Second batch: source from Sourcify (split only, nothing read)

`fetch_sourcify.py` found verified source for 308 more incidents before 2025, so 429 of 608 now have victim source. 77 of 409 addresses
asked for are not on Sourcify; 48 contracts behind proxies were added as `implementation`. `split_sourcify.py` then split them before anyone read the source
or ran a rule (`split_sourcify.jsonl`: chain id, address, compiler, sha256 of the sources; no contract code).

| | incidents | families |
|---|---:|---:|
| dev | 172 | 139 |
| held | 132 | 115 |
| excluded (family linked to both sides) | 4 | 2 |

A new incident in the family of an old one keeps its side. Kinship = same project, same address, or at least half of the own functions
shared; functions seen under a library path, or in more than 20 incidents, do not count. The first version of this rule lacked the library
part and joined 58 incidents to both sides through boilerplate; it was changed before any source was read. The same HELD rule applies.
Sourcify gives the implementation a proxy points to NOW: some are later, patched versions, and those incidents are marked `extern`.

## Dev result (AI labels by Claude, one reader, not human-checked)

| | incidents |
|---|---:|
| defect outside the 10 classes (prices, rewards, accounting) | 32 |
| defect in one of the 10 classes, in the linked source | 30 |
| defect in another contract or behind a proxy | 8 |
| unclear | 1 |

| class | incidents | caught by v14 / v13 |
|---|---:|---:|
| AccessControl | 12 | 2 (Ragnarok, NUM) |
| Reentrancy | 10 | 0 |
| CallToUnknown | 5 | 1 (BMIZapper) |
| TOD | 2 | no v14 rule run |
| Timestamp | 1 | 1 (LuckyTiger; the rule was fixed on this incident) |
| IntegerOU, DoS, DoSGas, UnusedReturn, UncheckedCall | 0 | |

Versions: rules_v14 @ 276c84e, rules_v14_ctu_ac @ be6911e, rules_v13 @ 4ae8fc8. 13 of the 30 had been seen by a rule thread or sit in a
folder it had read (`seen_by_rule_authors`). Some class choices are open: a caller-supplied contract whose answer is trusted (Visor, TempleDAO, Olympus, Exactly) fits neither
CallToUnknown nor AccessControl exactly. UnusedReturn alerts appear in 21 of 71 incidents, in the attacked function in 9, never as the cause.
One v14 alert is wrong: CoW `simulateDelegatecallInternal` always reverts after the delegatecall.

## Dev result, second batch (172 incidents; AI labels by Claude, one reader, not human-checked)

Labels (`labels_sourcify.py`, sha256 a206ad11...) were written before the alerts were looked at. 195 of 196 contracts compile with the
verified settings (the other is Vyper). Victim functions were read for incidents in the 10 classes; most out-of-scope rows rest on the PoC.

| | incidents |
|---|---:|
| defect outside the 10 classes | 78 |
| defect in one of the 10 classes, in the source we hold | 58 |
| defect in another contract, behind a proxy, or only a patched version found | 34 |
| unclear | 2 |

| class | batch 1 | batch 2 | both | caught |
|---|---:|---:|---:|---:|
| AccessControl | 12 | 27 | 39 | 5 |
| Reentrancy | 10 | 8 | 18 | 1 |
| TOD | 2 | 16 | 18 | no rule run |
| CallToUnknown | 5 | 2 | 7 | 1 |
| IntegerOU | 0 | 4 | 4 | no rule run |
| Timestamp | 1 | 0 | 1 | 1 |
| DoS | 0 | 1 | 1 | no rule run |
| UnusedReturn, UncheckedCall, DoSGas | 0 | 0 | 0 | |

Caught in batch 2: melo and AK1111 (open mint), Yodl (spends approvals), Defiway (uuid marked after the call). BabyDoge appears twice
(same contract). Shezmu `mint` is missed only because the contract is called MockERC20 and the rule skips Mock* names. The Timestamp alert on
NORMIE is doubtful: the random number only moves the size of a fee swap. `dev_labels_sourcify.jsonl` has one row per incident.
Order: fetch_sourcify, split_sourcify, run_sourcify dev, labels_sourcify, table_sourcify; why_sourcify prints what the CTU/AC walk sees.

## CVE

551 CVE records describe smart contracts (compilers, clients and WordPress plugins removed by keywords); 479 mention overflow. Only 7 say
"exploited in the wild" (`cve_exploited.jsonl`). A CVE is therefore not evidence of an attack.

## Run

Scripts are the ones used, with absolute paths of the cloud machine (`/home/user/src`, `/home/user/wt`). Order: filter_pre2025, split, comp, run,
labels. comp.py makes flattened files compile alone and adds small stand-ins for imports missing from the mirror (CFToken, BMIZapper).
