# PREREG mutation v3 — mutation positives for IntegerOU (redesigned), Reentrancy, Timestamp, TOD (written 2026-12-15, BEFORE generation)

Status: written before any v3 mutant is generated, rated, trained or evaluated; changes only by dated addendum. Requested by the user
via the formal peer ("yes chạy thêm, nghiên cứu sâu rộng hơn nữa", 2026-12-15) and by this session's user ("tiếp tục ... đạt mục
tiêu"). Predecessors: PREREG_mutation_v1/v2. Recipe shared with v2 unless stated: hosts (trainset rule-silent OtherLogic + smartscan
pre-0.8 with the v2 dedup/sealed/injected/near-gold exclusions, ≤ 6000 chars, v1/v2 kit rows excluded), compile gate (full/parse),
caps (≤ 1 per host, ≤ 2 per family/file, no operator > 50%), rule silence for the target class, line count kept.

## 1. Stricter "untrusted caller" (fixes the v2 IntegerOU failure cause 1, applied to every v3 operator)
A host function is skipped if it carries ANY modifier other than visibility/mutability/virtual/override/returns, or its body has
require/if on msg.sender (==, !=, a mapping indexed by msg.sender used as a boolean, hasRole, isOwner, _check*), or tx.origin.
Solidity < 0.5 functions without a visibility keyword are public; internal/private functions are not hosts.

## 2. Operators (each one edit family on one host function)
IntegerOU (pre-0.8 only):
- IO4 strip-and-unguard: a guard `require(B[k] >= P)` / `require(P <= B[k])` / `if (B[k] < P) revert|throw|return` precedes
  `B[k] = B[k].sub(P)` (k = msg.sender or an address parameter, P a uint parameter); the mutant deletes the guard line AND rewrites
  `.sub(P)` as `- P`. No other remaining condition may mention B[k] (fixes v2 cause 2: the guard on the balance itself is removed).
Reentrancy:
- RE1 CEI-swap: a write to B[k] (k = msg.sender or an address parameter; `= 0`, `-= x`, `= B[k].sub(x)`) precedes, in the same block, a
  value-bearing low-level call to msg.sender or that parameter (`.call.value(..)(..)`, `.call{value: ..}(..)`); the mutant moves the
  write to just after the call statement (after its `require(success)` line when the result is captured). transfer/send hosts are not
  used (2300 gas); hosts with a lock variable (locked/mutex/reentr/_status/entered in the body) are skipped.
Timestamp:
- TS1 exact-gate: in a function that pays (transfer/send/call value/mint/_mint) a `now`/`block.timestamp` comparison `>=, >, <=, <`
  in a require/if is replaced by `==`.
- TS2 time-randomness: an assignment `X = E % N;` whose target name matches /rand|random|winner|lucky|index|seed/i is rewritten as
  `X = uint(keccak256(abi.encodePacked(block.timestamp, msg.sender))) % N;` (`uint(keccak256(now, msg.sender)) % N` for < 0.5).
TOD:
- TD1 drop-minOut: delete `require(out >= minP)` / `require(minP <= out)` where minP is a uint parameter whose name matches /min/i.
- TD2 drop-deadline: delete `require(deadline >= block.timestamp|now)` (either order) where deadline is a parameter.
Classes with fewer than 60 kept mutants rate all of them; fewer than 20 → class reported infeasible.

## 3. Validity gate per class (before any training)
60 mutants + 60 decoys (30 unmutated hosts, 15 natural positives, 15 natural neg_fix of the class; for classes without neg_fix rows:
30 rule-silent OtherLogic rows), two isolated raters (KEY-free, same DEFINITIONS as the gold kits). Pass: agreed VULN ≥ 0.90 point,
one-sided Wilson LCB ≥ 0.80, AC1 ≥ 0.4, decoy rate < mutant rate. Fail → no arm for that class.

## 4. Training and evaluation (v2 §3 recipe)
UniXcoder arm M per passing class (seed 20261215, plus seeds 1-3 for the robustness check of v2 A4), TF-IDF secondary. Evaluation on
agreed natural agent gold of the class from agent_gold_v1_480, v1_714, v2_66, human_gold_v3, human_gold_v4. Comparators: RULE-ANY,
RULE-BEST (the single v10 rule of the class with the highest AP on this gold — chosen after seeing gold, so it favours the
comparator), DIFF-ONLY (regex of the operator surface). POSITIVE iff the worst seed's paired-bootstrap 95% lower bound of
AP(M) − max AP(comparators) > 0. Declared secondary: no-gold-families variant.

## 5. Not evidence
Generator development counts, v1/v2 kit items, agent relabels as labels, cloud-branch numbers.

## Addendum A1 (2026-12-15, after generation, BEFORE any v3 kit is built)
- mutate_v3.py at 3d0dd05, `--max-files 8000` (stopped by the smartscan pool: 1008 files had a candidate), sealed lists incl.
  sealed_test_v2 hashes; 694 host files rule-checked, 0 failures. Smartscan skips: injected 12806, duplicate/trainset 15327, no solc
  1143, sealed 31, near-gold 4.
- Kept: IntegerOU 459 (IO4 only, 328 families); TOD 54 (TD1 27, TD2 27; 46 families; smartscan 47, trainset 7); Timestamp 8;
  Reentrancy 2. By §2, Timestamp and Reentrancy (< 20) are reported INFEASIBLE. Timestamp had 374 compilable TS1 candidates but the
  50% operator cap with only 4 TS2 mutants kept TS1 at 4 — a consequence of the frozen cap, recorded, not rescued. Reentrancy: the v3
  strict filter plus "write then value call to the caller, no lock" is rare in this corpus (4 candidates).
- Kits: IntegerOU 60 mutants + 60 decoys (§3). TOD: all 54 mutants (§2) + 60 decoys; when fewer unmutated hosts of OTHER kept
  mutants than 30 exist (TOD: none, every mutant is in the kit), the shortfall is filled with rule-silent OtherLogic rows, so a rater
  never sees both sides of a pair. Natural decoys exclude every earlier kit row.

## Addendum A2 (2026-12-15) — IntegerOU gate; TOD kit defect (recorded BEFORE TOD is re-rated)
- Kit defect (found by the formal peer): validity_kit.py copied human_gold_v3/DEFINITIONS.md, which has only IntegerOU and
  UnusedReturn sections, so the TOD kit shipped WITHOUT a TOD definition. The first TOD rating (one rater finished, one stopped) is
  DISCARDED unread and unscored. Fix: the builder takes the first definitions file that contains the kit's class (human_gold_v3,
  then human_gold_v1 = the 480/714 text; TOD section identical to agent_gold_v1_480 and human_gold_v4) and asserts the section is
  present; a rebuild skips its own directory when excluding earlier kit rows. The rebuilt TOD items are byte-identical to the
  original kit; only DEFINITIONS.md changed (now IntegerOU, UnusedReturn, Timestamp, TOD). TOD is re-rated by two fresh raters.
- IntegerOU (DEFINITIONS section present; items verified identical to what each rater saw): AC1 0.983; IO4 mutants agreed VULN
  58/60 = 0.967, one-sided Wilson LCB 0.904; unmutated hosts 0/30; natural positives 3/15, neg_fix 3/9 (decoys 0.111) → **PASS**.
  Rater-raised ambiguities (both raters, design input only): trusted-only operands, view/pure wraps whose result is only returned,
  additions bounded by ETH/token supply, a self-harm wrap, a uint32 cast — all on decoys/natural rows except 2 mutants.
  Protocol note: one rater wrote and deleted a temporary file one level above its folder (the peer's scratchpad, no KEY nearby).

## Addendum A3 (2026-12-15) — TOD gate (re-rated with the fixed DEFINITIONS; items/definitions verified identical to the kit)
- AC1 0.817, agreement 0.895. Mutants agreed VULN 22/54 = 0.407, LCB 0.304 → **FAIL**; arm M for TOD not trained (no rescue).
  Per operator: TD1 (drop minOut) 20/27 = 0.74; TD2 (drop deadline) 2/27 (11 no agreement). Decoys: rule-silent OtherLogic 0/30,
  natural positives 2/15.
- Cause (operator defect, design input for a later prereg only): TD2's pattern also matched signature-expiry checks — permit /
  delegateBySig (~14) and signed-price purchases (~4); removing a signature expiry is not order dependence (raters split: "approve
  race" vs "front-running yields the identical approval"). TD1's 7 SAFE: unused-min Dutch auctions and bounds enforced in unseen
  helpers. A redesign must restrict deadline removal to swap/deposit/mint/redeem functions whose output is computed from pool state,
  exclude permit/delegateBySig/signed-order verification, and report TD1/TD2 separately.

## Addendum A4 (2026-12-15) — IntegerOU results (train_eval_v3.py at 12eff01; out/eval_v3_IntegerOU.json, local)
- Gold: 329 agreed IntegerOU items, 39 VULN (prevalence 0.12). Arm M: 459 IO4 mutants (0 gold-identical) + hosts + 2295 rule-silent
  OtherLogic + neg_fix. Comparators AP: RULE-BEST (INT_V11_USER_OPERAND) 0.208, RULE-ANY 0.161, DIFF-ONLY 0.119.
- UniXcoder AP by seed: 0.204 / 0.233 / 0.216 / 0.258 (mean 0.228); worst-seed AP − max comparator +0.015 [−0.109, +0.150] →
  **NEGATIVE**. No-gold-families 0.223 [−0.073, +0.126]. TF-IDF (secondary) 0.277.
- Reading: valid IO4 mutants (58/60 VULN) do not transfer to natural IntegerOU gold, whose few true positives are of other shapes
  (open mints, signed balances, sums in guards; v3 A1 of label_grade). Mutation v1–v3 net: one class (UnusedReturn) with a useful but
  not seed-robust model; IntegerOU, TOD, Timestamp, Reentrancy without a positive arm.
