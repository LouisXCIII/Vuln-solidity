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
