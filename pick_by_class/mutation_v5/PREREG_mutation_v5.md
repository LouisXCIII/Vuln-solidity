# PREREG mutation v5 — guard removal on real code + LLM-synthesised pairs for the rare classes (DRAFT 2026-12-16, before any mutant)

Status: draft for the formal session's review; frozen at the commit that marks it FINAL; changes only by dated addendum.

## 0. Why (measured, not assumed)
- User goal (binding): ≥ 5,000 training samples for each of the 8 labels; per-class precision ≥ 0.98 at the gate (PREREG gate_v3 R2).
- Genuine natural positives for CTU / Reentrancy / TOD are rare: strict CTU fires on ~0.04 % of modern functions (Zellic D4, 21 / 50k);
  291 non-sealed audit contests hold 23 CTU findings; contest findings are already in release_weak_v1 (25,973 rows).
- Real code that can HOST a vulnerability by deleting one guard is the largest honest reservoir. On all local code + DISL (decomposed,
  514k Etherscan files, MIT), after the formal exclusions, distinct host functions (4-gram J ≥ 0.5 clusters) are (DISL_HOST_COUNTS.json):
  CT_G1 1,175 clusters (1,791 rows), CT_G2 28, CTU_NAT 861 (candidates), RE_G1 1,453 (1,703), TOD_G1 1,120 (1,626), DOS_G1 235 (260);
  plus local contests + FORGE + Zellic D2/D4 ≈ 230 CT_G1, 320 CTU_NAT, 200 RE_G1, 190 TOD_G1 (formal checks pending for those).
- Real distinct code therefore tops out at ~2,000 clusters per rare class. The remainder to 5,000 needs synthesis (user decision
  2026-12-16: "kết hợp" DISL first, LLM synthesis for the rest).

## 1. Sources and arms
- Arm A (real hosts, guard removal): DISL host rows after formal exclusions (disl_hosts_EXCLUDE_contracts.tsv, _functions.tsv);
  local hosts (291 non-sealed contests — families_held excluded by normalised-name match, FORGE-Curated, Zellic D2 label part, D4 after its
  EXCLUDE lists) after the same formal checks.
- Arm N (natural candidates): CTU_NAT rows (and any natural RE / TOD candidates) are CANDIDATES, never positives by construction; they
  enter y only through the agent-label protocol (two isolated raters + Sonnet 5.5 tie-break + A5 QC; A17 / A23 definitions).
- Arm B (LLM synthesis): see §4.
- Excluded everywhere: DAppSCAN, ASE25 / ACToolBench (sealed_test_v1), sealed_test_v2, sealed_test_contest_v1 families, DHL ≥ 2025,
  GATE98 t2, pairs_v3 val/test/sealed, D3 holdout clusters, release_v2 eval_agent_gold, eval_v7v8_reserve, SCRUBD, Salzano,
  SmartBugs-curated, handlabel*, independent_test.

## 2. Operators (Arm A) — deletion only, fixed before generation
Each mutant = its host function with exactly the listed tokens deleted (diff = the guard only); everything else byte-identical.
- CT_G1 (CTU): delete the access gate in front of a low-level call / functionCall whose target or calldata is caller-controlled:
  `only*` modifier(s), `require(msg.sender == …)` / `if (msg.sender != …) revert …`, `_check*(…);`, `require(hasRole(…))`.
  Postcondition: CTU v12 fires on the mutant and did not on the host.
- CT_G2 (CTU): delete the whitelist `require(allowed[target] …)` on the call target. Same postcondition.
- RE_G1 (Reentrancy): delete `nonReentrant` from a function whose external call (call{value} / sendValue / safeTransferETH / _safeMint
  / safeTransferFrom / onERC*Received path) is followed by a storage write. Precondition additionally: no other lock in the function or
  its modifiers (custom `locked` / `_status` require), and the written slot is read before the call (balance / share / claimed state).
- TOD_G1 (TOD): delete the slippage enforcement — the `require(… >= min*Out …)` statement, or replace the slippage argument passed on to a
  router / pool call with 0. The parameter stays in the signature.
- DOS_G1 (DoS): delete the length bound `require(arr.length <= MAX)` in front of a loop with an external call. Low yield (235 clusters);
  DoS already exceeds 5,000 in release_weak_v1, so DOS_G1 runs only if its gate passes and is reported separately.
- Validity per mutant (all required): compiles with the host's pragma-matched solc (static compile only, no execution); diff = guard
  only; the postcondition holds; function near-dup (J ≥ 0.5) re-check of the MUTANT vs every eval / holdout function (formal session).

## 3. Operator validity gate (per operator, before scale generation)
- Kit: 60 mutants + 60 decoys, one per cluster, stratified by era (≥ 0.8 / older) and source (DISL / contests / other), shuffled, KEY-free.
- Decoys: the same hosts' sibling functions with a semantics-preserving deletion of the same size (an event emit, a redundant
  check on a non-security value, a comment / NatSpec block) — so the edit itself is not a signal.
- Raters: the agent-label protocol (two isolated raters + Sonnet tie-break + QC), A23 definitions; raters see contract name, callers and
  helper bodies, never the operator or the host.
- PASS: Wilson 95 % LCB of P(VULN | mutant) ≥ 0.80 AND decoy VULN rate ≤ 0.10. A failed operator is not used; one revision allowed
  by addendum with a fresh kit.

## 4. Arm B — LLM-synthesised pairs (fills the gap to 5,000 only)
- Generator: Opus 5.5 subagents (Fable 5.1 if available), fixed prompt per class carrying only the class definition (A23 / strict CTU),
  a diversity spec, and NO real contract code from any source. Each call returns a (vulnerable, fixed) pair of one modern (≥ 0.8)
  contract of 40–200 lines.
- Diversity spec (sampled, recorded per item): protocol kind (router, aggregator, bridge adapter, vault, staking, lending, NFT market,
  multisig / executor, governance, launchpad), naming style, OZ vs custom base, upgradeable vs not, and how the vulnerability is reached
  (direct parameter, struct field, encoded payload, stored config set by anyone, …).
- Validity per pair: both compile; the diff is local to the vulnerable function; the vulnerable version satisfies the class rule
  postcondition where one exists (CTU v12, RE_G1 shape, TOD_G1 shape); exact + J ≥ 0.5 dedup within Arm B and vs Arms A / N and vs all
  eval / holdout functions.
- Gate: the §3 gate per class on 60 vulnerable + 60 fixed versions (fixed = decoys), one per synthesis cluster.
- Quota: Arm B adds only what is missing to reach 5,000 rows per class after Arms A + N; it never exceeds 60 % of a class's rows.
- Fixed versions are negatives for the same class only (the pair's other classes are unlabelled).

## 5. Labels, weights, splits
- y = 1 for gate-passed mutants and Arm B vulnerable versions; y = 1 for Arm N items rated VULN. Hosts' originals are NOT automatic
  negatives: they become negatives only when rated SAFE in an agent-label wave (a sample per operator); otherwise unlabelled.
- Provenance: prov '<arm>_<op>:V5', src_kind 'mut_v5' / 'synth_v5' / 'nat_v5'; cluster id recorded per row.
- Cluster weighting in training: Σ w = 1 per (class, cluster); rows and clusters both reported (A22 lesson).
- Splits: train only. Model selection stays on release_v2 val (gate_v3 §2); every v5 row is family- and cluster-disjoint from it.

## 6. Use and evaluation
- v5 rows are training data only: never in calibration C, never in any holdout or reported eval (release_v2 eval, H1–H3).
- Ablations reported on H1 (and release_v2 eval): base vs + Arm A vs + Arm A + N vs + Arms A + N + B, same seeds; a per-arm
  "synthetic vs natural" gap (model score on held-out mutants vs natural positives) is reported as a shortcut diagnostic.

## 7. Reporting
- Per class: rows and clusters per arm and era; gate results per operator; dropped counts per check; final counts vs the 5,000 target.

## R1 (2026-12-16, formal review of 5de77b9; before any mutant) — binding; supersedes the text above where they differ
1. Rule-feature circularity. Every Arm-A CTU mutant carries a v12 PID by construction, and gate_v3 uses v10 / v12 PIDs as inputs. So:
   (a) the gate_v3 ablation −rules is reported with and without v5 rows; (b) H1 per-class results are also reported on positives where
   no rule fires (rule-silent recall); (c) training includes rule-firing negatives: host / candidate functions where v12 (or the class
   rule) fires but which are rated SAFE (CTU_NAT candidates rated SAFE are the main source), so the PID is not a label proxy.
2. Generator ≠ raters. Arm B (generated by Opus) and any Opus-written decoys are gated by raters of a different model: Fable rater +
   Sonnet tie-break. If Fable is unavailable, Arm B is marked "same-model, not final" and stays out of release_v4 until gated that way.
3. Arm B decision rule, declared now: the H1 ablation A+N vs A+N+B is decisive. Arm B stays in the final model only if it does not
   reduce H1 AP or rule-silent recall (one-sided family-cluster bootstrap, α = 0.05); otherwise the final model is A+N. Diversity
   report: within-Arm-B pairwise 4-gram J distribution and the share of items in clusters of size ≥ 2 at J ≥ 0.5.
4. Length / style shortcut. For Arm B the vulnerable and fixed functions differ only in that function and their lengths match within
   ±10 %. For Arm A, the size-matched decoys (§3, same-size semantics-preserving deletions on the same hosts) are also added to TRAINING
   as negatives of the operator's class, so "shorter / edited = vulnerable" is not learnable.
5. Gate arithmetic: Wilson 95 % LCB ≥ 0.80 at n = 60 requires ≥ 54 / 60 VULN. The operator's rated precision is reported as the
   training-label noise estimate for that operator, not as an evaluation precision.
6. Mutant re-check: every generated mutant (and Arm B item) is checked by the formal session for function near-dup (J ≥ 0.5) vs eval /
   holdout functions AND vs the functions of the D3 holdout contracts; I provide a TSV (mutant_id, src_sha1, fn, code_path).
7. TOD_G1 expected outcome under A23 ("first-come displacement is VULN when there is an incentive"): removing the min-out check (or
   passing 0) exposes the caller to sandwich / front-running with a direct profit for the attacker, so the expected rating is VULN and
   the expected gate result is PASS. Unlike TOD_DEFI_NODEADLINE (3 / 45; a missing deadline alone was rated SAFE), TOD_G1 removes the
   price bound itself. If the gate fails, TOD_G1 is dropped; the definition is not reinterpreted.
8. Pinning: postconditions use pick_by_class/rules_v12/ctu_rules_v12.py at f2431df and mutation_v5/hosts_v5.py at 71b3320 (recorded
   with their sha256 in the kit KEY); compile checks use the highest locally installed solc satisfying the host pragma, recorded per
   mutant. §7 reports every arm by era; DISL modern (≥ 0.8) clusters after exclusions: CT_G1 912, RE_G1 1,001, TOD_G1 529, CTU_NAT 559,
   DOS_G1 141.
FINAL as of this commit.

## A1 (2026-12-16, before any mutant) — compile check is infeasible for most hosts; graded validity instead
Measured: DISL decomposed files are fragments of multi-file projects (they reference contracts from sibling files without imports):
7 / 40 random DISL host files compile standalone (22 have unresolved imports, 11 flat files fail with "Identifier not found").
Contest repos need their lib dependencies. `solc --stop-after parsing` (no name resolution) exists from 0.7.x; not in ≤ 0.6.
Replacement for "compiles" in §2 / R1, recorded per mutant as validity_level, and checked on host AND mutant:
- 'compile': host compiles standalone with the pragma-matched solc → the mutant must compile too (Zellic multi-file sources, flat files).
- 'parse': otherwise, pragma ≥ 0.7 → host and mutant both pass `solc --stop-after parsing` with the pragma-matched solc.
- 'structural': otherwise (≤ 0.6) → the deleted span is exactly one complete modifier invocation or one complete statement as located by
  the pinned function parser, and parentheses / braces stay balanced in the mutant function.
A mutant that fails its level is discarded. The share of each level is reported per operator and era; the validity gate kit (§3)
is stratified so each level present in ≥ 10 % of an operator's mutants has ≥ 10 kit items, and gate results are reported per level.
Pragma-matched solc = the highest installed release satisfying the full pragma range (upper bounds included); the local
solc-v0.5.17 binary reports 0.5.16 and is not used for =0.5.17 pragmas (those fall back to 'structural').

## A1.1 (2026-12-16, formal review of A1; before any mutant) — conditions on graded validity
1. The §3 gate is run and must PASS separately per validity level (≥ 54 / 60 VULN and decoy VULN ≤ 0.10 for each level); levels are not
   pooled; a level that fails is not used for that operator.
2. The rule postcondition applies at every level, computed with the pinned rules (R1.8); the share of mutants per level × operator × era
   is reported.
3. Pre-declared ablation: train without 'structural' rows; if H1 AP and rule-silent recall do not drop (one-sided, CI includes ≥ 0) the
   structural rows are kept, otherwise both models are reported and the final model is the one without them.
4. Every mutant at every level passes a token-level check (pinned tokenizer of check_external_pool.BP): each deleted span is exactly one
   complete modifier invocation, one complete statement, or one `if (…) { … }` revert block (or one identifier replaced by 0 for TOD_G1),
   and the mutant's tokens equal the host's tokens with only those spans removed / replaced.
5. Per row: validity_level and the solc version actually used ('=0.5.17' pragmas have no matching binary → 'structural').
6. D2 hosts come from the D2 LABEL part only: the 788 v7/v8 eval-reserve keys (out/v7/d2_rules_reserve.jsonl.gz) are excluded from hosts
   (8 had slipped into the first local export; fixed). release_weak_v1 D2-derived rows checked: 1,041 train rows, 0 in the reserve.

## A2 (2026-12-17) — validity-gate results (§3 / A1.1): every operator × level FAILS
Rater1 Opus 5.5; rater2 Opus 5.5 (Fable limited in both sessions → A20; same-model caveat); Sonnet 5.5 tie-break on disagreements / UNSURE.
Decoys: same op and level, era-matched where available; n stated. Gate: ≥ 54 / 60 mutants VULN (Wilson LCB z = 1.645 ≥ 0.80) and decoy
VULN ≤ 10 %. CT_G1 independently recomputed by the formal session (exact match).
| kit | mutants VULN | LCB | decoys VULN | decoy UCB | AC1 | tie-broken | result |
| CT_G1 compile | 26/60 | 0.333 | 0/60 | 0.043 | 0.948 | 4 | FAIL |
| CT_G1 parse | 15/60 | 0.170 | 0/60 | 0.043 | 0.978 | 2 | FAIL |
| CT_G1 structural | 39/60 | 0.544 | 0/34 | 0.074 | 0.938 | 3 | FAIL |
| RE_G1 compile | 12/60 | 0.129 | 0/48 | 0.053 | 0.965 | 4 | FAIL |
| RE_G1 parse | 4/60 | 0.030 | 0/60 | 0.043 | 0.952 | 7 | FAIL |
| RE_G1 structural | 8/60 | 0.077 | 0/60 | 0.043 | 0.961 | 4 | FAIL |
| TOD_G1 compile | 50/60 | 0.740 | 1/17 | 0.226 | 0.905 | 5 | FAIL |
| TOD_G1 parse | 44/60 | 0.631 | 2/60 | 0.096 | 0.922 | 8 | FAIL |
| TOD_G1 structural | 49/60 | 0.721 | 2/34 | 0.163 | 0.917 | 9 | FAIL |
Diagnosis (exploratory, on these items; they are spent and never used for training):
- CT_G1: 950 / 1,570 CT_G1 mutants are plain ETH value-sends with empty calldata (raters: access control, not CTU); root cause
  ctu_rules_v12 CTU_V12_PARAM_TARGET fires on p.call{value:x}(""). Among kit mutants: calldata calls both-VULN 65 / 90, delegatecall 7 / 8,
  plain value-send 7 / 82. SAFE calldata cases: caller-chosen contract with fixed selector and fixed recipient, or behind multisig /
  timelock / signature checks.
- RE_G1: raters cite A23 (admin-configured token), CEI already holding (state written before the call), or no state an attacker can
  exploit; deleting nonReentrant rarely creates an exploitable reentrancy in real code.
- TOD_G1: near-miss; SAFE cases are ERC4626 deposit with minShares 0 (SAFE under A23), mock / empty functions, slippage still enforced or
  forwarded elsewhere.
Consequence: no Arm-A mutant enters training. Revisions (one per operator, §3) need their own addendum BEFORE a fresh kit drawn only
from clusters absent from these 9 kits.

## A3 (2026-12-17, user decisions after A2; written before any new kit or data change)
User chose all four: (1) one §3 revision for TOD and CTU with fresh kits; (2) Arm B when Fable is available; (3) failed-operator
mutants as weak labels at their measured noise; (4) clean the CallToUnknown weak labels of release_weak_v1.
1. §3 revisions (once each; same gate per level: ≥ 54 / 60 VULN, decoy VULN ≤ 10 %; kits drawn ONLY from clusters absent from the nine
   spent A2 kits; spent items never enter training under any arm).
   TOD_G1b = TOD_G1 restricted to functions that (a) contain a swap / liquidity call (swap*, exchange*, addLiquidity*, removeLiquidity*,
   or a router / pool call receiving the slippage argument); (b) are not ERC4626 deposit / mint / withdraw / redeem (by name, or
   previewDeposit / convertToShares / IERC4626 in the function) — A23 SAFE; (c) have ≥ 1 state write or external call besides the
   removed check (no mocks / empty bodies); (d) after the mutation the slippage parameter appears in no remaining comparison and is not
   forwarded to any call.
   CT_G1b = CT_G1 restricted to mutants whose exposed call is (a) a delegatecall to a caller-controlled target, or (b) a low-level call /
   functionCall* whose calldata argument is, or is built from, a bytes parameter of the function; and excluding functions with a
   signature / multisig / timelock check (ecrecover, isValidSignature, ECDSA, threshold / signatures, queuedTransactions, timelock).
   Plain value-sends (empty calldata) and fixed-selector calls are excluded. RE_G1 is not revised (A2: 4–12 / 60).
2. Failed-operator mutants as WEAK labels (supersedes §5 "not used" for this purpose only): y = 0, y_weak = 1, w_weak = the operator
   × level mutant VULN rate measured in A2, prov 'mut_v5_failed:<op>_<level>:WEAK'; training only (never calibration / eval). Admitted:
   TOD_G1 compile / parse / structural (0.833 / 0.733 / 0.817) and the CT_G1 calldata + delegatecall subset (pooled A2 both-VULN rate
   72 / 98 = 0.735 as w_weak; plain value-sends excluded). RE_G1 (≤ 0.20) is not admitted. Spent kit items excluded. Decided by the H1
   ablation exactly as Arm B (R1.3): kept only if H1 AP and rule-silent recall do not drop.
3. CallToUnknown weak-label cleanup of release_weak_v1 (backup first; README + COUNTS updated): drop rows whose anchor line is a
   library helper (OZ Address / SafeERC20, 334 corpus rows) or a plain value-send (61 corpus rows + the top-up rows so classified);
   for calldata_call, delegatecall and other (corpus) and the enr* rows: a blind agent sample of ~40 per kind (family-disjoint; two
   raters + Sonnet tie-break) gives a precision per kind; a kind is dropped if its precision < 0.50, otherwise kept with w_weak = precision.
4. Arm B waits for Fable (R1.2); nothing is generated before then.

## A3.1 (2026-12-17, formal review of A3; before acting) — conditions
1. No double use: the TOD_G1b / CT_G1b gate-kit clusters are excluded from the A3.2 weak pool; if a G1b level PASSES, its mutants enter
   as y = 1 at full weight and are removed from the weak pool (no row in both).
2. Weak weights carry their Wilson 95 % interval: TOD_G1 0.833 [0.73, ·] / 0.733 [0.63, ·] / 0.817 [0.71, ·], CT_G1 calldata+delegatecall
   subset 0.735 [≈0.64, ·]; w_weak = point estimate; a sensitivity ablation uses the lower bounds; if H1 conclusions differ, both are reported.
3. CTU cleanup sample: 40 items per kind, family-disjoint, with ≥ 30 % decoys from known-SAFE CTU negatives mixed in; two raters
   (rater2 Fable if available, else fresh Opus with the same-model caveat) + Sonnet tie-break + QC. A kind is decided by its Wilson 95 %
   interval vs 0.50 only when the interval excludes 0.50; if it straddles 0.50, 40 more items are rated once (pre-declared single
   extension) and the point estimate then decides.
4. The A3.2 / Arm B keep-or-drop rule uses both H1 AP and rule-silent recall (R1.1).
5. Every removed CTU row is logged (row_id, kind, reason) in release_weak_v1/DROPPED_ctu_cleanup.tsv, with a backup and README / COUNTS
   updated; the formal release check is re-run afterwards.

## A4 (2026-12-17) — A3.1.3 CTU weak-label blind sample: result and applied decisions
Kit: 219 sampled rows (one per source file) + 94 known-SAFE decoys (30 %); rater1 Opus, rater2 Opus (Fable limited; same-model caveat),
Sonnet tie-break on 17 / 313; AC1 0.952; decoys 0 / 94 VULN (Wilson 95 % UCB 0.039).
| stratum | population | VULN | precision | Wilson 95 % | decision |
| corpus calldata_call | 977 | 24/40 | 0.600 | 0.446–0.737 | straddles 0.50 → one extension (+40) |
| corpus delegatecall | 590 | 8/39 | 0.205 | 0.108–0.355 | drop |
| corpus other | 378 | 3/40 | 0.075 | 0.026–0.199 | drop |
| top-up calldata_call | 79 | 3/40 | 0.075 | 0.026–0.199 | drop |
| top-up delegatecall | 34 | 0/25 | 0.000 | 0.000–0.133 | drop |
| top-up other | 27 | 0/20 | 0.000 | 0.000–0.161 | drop |
| injected12 | 43 | 7/15 | 0.467 | 0.248–0.699 | straddles 0.50 → extension: the population has only 15 distinct files, so the remaining 28 rows are rated (family-disjointness relaxed for this stratum; stated) |
Applied to the whole populations (ctu_sample_kit.py --apply): corpus CTU labels cleared 969 (train 927, val 41, test 1), top-up rows
removed 140; logged in DROPPED_ctu_cleanup.tsv. CTU train positives (strong ∪ weak) after steps 1–2: 948 (2,919 before any cleanup).

## A4.1 (2026-12-17) — A3.1.3 single extension: result (decision per the committed rule; not yet applied to the release)
Extension kit: 40 corpus calldata_call (unseen files) + 24 injected12 (remaining 28 minus 4 unviewable) + 28 unused decoys; rater1 / rater2
Opus, Sonnet tie-break 4 / 92. Pooled with A4 (point estimate decides; Wilson 95 % and the LCB-rule outcome reported beside it):
| stratum | first | extension | pooled | precision | Wilson 95 % | A3.1.3 decision | LCB rule |
| corpus calldata_call (977 rows) | 24/40 | 15/40 | 39/80 | 0.487 | 0.381–0.595 | drop | undecided |
| injected12 (43 rows) | 7/15 | 12/24 | 19/39 | 0.487 | 0.339–0.638 | drop | undecided |
| decoys | 0/94 | 0/28 | 0/122 | 0.000 | 0.000–0.031 | — | — |
Consequence if applied: the only CallToUnknown labels left in release_weak_v1 are the 2 contest judge-QA rows.
Applied 2026-12-17 after the user confirmed ("Bỏ theo quy tắc"): corpus calldata_call CTU labels cleared (train 903, val 46, test 28),
injected12 rows removed (43); logged in DROPPED_ctu_cleanup.tsv. release_weak_v1 CallToUnknown train positives: 2 (the contest judge-QA
rows). CTU must be rebuilt from CT_G1b (if it passes), the A3.2 calldata / delegatecall weak mutants (w_weak 0.735) and Arm B.

## A5 (2026-12-17) — §3 revision gates (A3.1): both FAIL; no further revision allowed
Only the parse level reached 60 distinct clusters after the formal EXCLUDE, the spent-cluster exclusion and the A3 definitions
(g1b_filter.py: CT_G1b mutants 42 / 213 / 19, TOD_G1b 13 / 84 / 37 by level); other levels are not gated and not used.
Rater1 / rater2 Opus (Fable limited), Sonnet tie-break.
| kit | mutants VULN | LCB | decoys VULN | decoy UCB | AC1 | tie-broken | result |
| CT_G1b parse | 50/60 | 0.740 | 0/60 | 0.043 | 1.000 | 2 | FAIL (mutants) |
| TOD_G1b parse | 54/60 | 0.818 | 1/9 | 0.377 | 0.878 | 7 | FAIL (decoy rate 1/9 > 10 %; mutants pass) |
Notes (descriptive, not a re-interpretation): the TOD_G1b decoy rated VULN is a sibling Uniswap V3 mint passing amount0Min / amount1Min = 0,
i.e. the decoy itself carries a natural TOD bug — the decoy pool (sibling functions of swap hosts) is not reliably SAFE for TOD. CT_G1b
SAFE reasons: whitelist modifiers not recognised by the filter (withAccess(target, selector), permit lists), owner gates inside a called
internal function, upgradeTo paths.
Consequence: no Arm-A mutant enters training as y = 1. Under A3.2 the non-kit TOD_G1 / CT_G1 calldata+delegatecall mutants stay in the
weak pool at their A2 weights; the TOD_G1b / CT_G1b kit clusters stay excluded from it (A3.1.1).

## A3.2 applied (2026-12-17) — failed-operator mutants as weak rows (topup_mutants_v5.py)
Pool after formal EXCLUDE, all 11 spent kits' items / clusters, CT plain value-sends and TOD mutants without a swap / liquidity call
(359, the TOD_G1 failure mode, no anchor line): CT_G1 315, TOD_G1 290 mutants. enrich_integrate_v9 slices (0 sequence leaks vs dataset_v12
val/test; intra duplicates dropped; most slices text-mode because DISL fragments do not compile). Rows added to train (y = 0, y_weak = 1):
CT_G1 compile 66 / parse 207 / structural 18 (w_weak 0.735), TOD_G1 24 / 175 / 82 (w_weak 0.833 / 0.733 / 0.817).
release_weak_v1 train positives: CallToUnknown 293, TOD 9,168. Backup before: code_backups/data_backups_2026-12-16/release_weak_v1_before_mut_v5.
Kept in the final model only per R1.3 / A3.1.4 (H1 AP and rule-silent recall; lower-bound weights as sensitivity).
