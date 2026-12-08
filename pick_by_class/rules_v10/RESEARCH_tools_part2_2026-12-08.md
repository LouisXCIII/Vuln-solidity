# RESEARCH part 2: the five classes part 1 does not cover, and the "veto condition" method (2026-12-08)

Scope. `RESEARCH_tools_2026-12-08.md` (part 1) covers AccessControl, TOD, DoS and Reentrancy. This file covers the five classes it does
not: **IntegerOU, Timestamp (incl. BadRandomness), UnusedReturn/UncheckedCall, CallToUnknown, DoSGas** — which are exactly the classes
where `RESULTS_anchor_sbcurated_2026-12-08.md` measured the weakest rules. It also records five tools that appear nowhere in our docs
(MadMax, VeriSmart, SolType, SMTChecker, solc-verify) and one method (Detecti anti-patterns) that is the single most directly applicable
result found.

Same conventions as part 1: section (a) = tools and papers with conditions and reported numbers; (b) = new or refined rule conditions
naming the existing rule id; (c) = not statically detectable. Everything below was read from the **primary PDF** this session unless
marked **[unverified]** (secondary source only). Existing v10 rules are the baseline; part 1 is not repeated.

**Read §0 first.** It changes how the other sections should be used.

---

## 0. The method finding: our precision problem is a *veto* problem, not a *trigger* problem

Oss & Budde (arXiv 2410.17204) built a 60-contract human-labelled set (20 per class) and ran Slither, Mythril and Remix on it. Their
Table 6:

| Vuln. | Slither Pr / Sp | Mythril Pr / Sp | Remix Pr / Sp | Detecti Pr / Sp |
|---|---|---|---|---|
| Unchecked Return Value | .19 / .09 | .22 / .39 | .19 / .09 | **1.00 / 1.00** |
| Reentrancy | .05 / .34 | .07 / .63 | .03 / .41 | 0 / 1.00 |
| Timestamp Dependence | .08 / .10 | .40 / .02 | .07 / 0 | **.80 / .98** |

Their ground truth (Table 2): 60 contracts, **13 true positives against 169 false-positive sites** — urv 5 tp / 23 fp, ree 3 tp / 79 fp,
td 5 tp / 67 fp. Overall, **92 % of everything the three tools flagged was a false positive**. The abstract reports a **92 %–100 %
reduction in false positives**, i.e. 324 warnings re-classified, on these three classes.

Two consequences for us.

1. **Our numbers are normal, not broken.** `RULES_Reentrancy.md §7` reports v10 precision 0.10 / 0.06 on our trainset; `RULES_*.md`
   report 0.087 (`TIME_001`) and 0.118 (`TIME_003`). Slither and Remix score .05 and .03 on reentrancy and .08 and .07 on timestamp
   **against human labels**. A weak-class precision near 0.1 is the state of the practice for a pattern trigger, so it is not evidence
   that our triggers are wrong. (This is the same conclusion as the independent measurement in
   `RESULTS_anchor_sbcurated_2026-12-08.md`: L1 anchor recall 0.946 with precision unchanged.)
2. **The win comes from vetoes, not from better triggers.** Detecti keeps the same naive triggers and adds only *anti-patterns*: static
   conditions that, when matched, mean the finding cannot be exploited. That alone moved urv from .19 to 1.00 and td from .08 to .80. The
   cost is recall: on urv one tp was wrongly vetoed; on ree precision collapsed to 0 because Detecti only looks inside a single function
   and never analysed the three tp at all.

**This is the shape our v11 work should take.** Every new rule in sections 1b–5b below is written as a **veto** (`*_NOT` condition on an
existing anchor), not as a new trigger, because:

- Our FP count is prevalence-driven: FP ≈ prevalence × |OtherLogic|. Adding triggers raises FP mechanically; adding vetoes cannot.
- A veto is the one rule shape that is safe under the label-mechanism mismatch documented in `RULES_DoS.md` / `RULES_TOD.md` (71
  `not_DoS_by_title`, 155 Erebus MEV rows): a veto removes rows, so it cannot inherit the wrong mechanism.
- In the label model (`rules_v11/label_model.py`), a veto is an LF with high `b_j` inverted — it contributes a *negative* log-ratio, which
  is exactly what the OR-vote in `label_unified_v9` cannot express. The synthetic validation showed OR at precision 0.292 against 0.953
  for the posterior; vetoes are the main thing OR throws away.

Detecti is GPLv3 at https://github.com/Oss28/Detecti and parses with Surya; the artifact is doi 10.6084/m9.figshare.26121655. Runtime
(Table 5, 20 contracts): Slither 11.5–12.5 s, Detecti 12.3–16.1 s, Mythril 16 658–55 655 s. A veto layer is therefore essentially free
at our scale.

One concrete bug they document that we should check in our own rules: **Slither and Remix count an `emit` as a state change**, contrary
to the Solidity specification, which is a large part of their 52 and 34 reentrancy FPs. See 3b-V5.

---

## 1. IntegerOU

### 1a. Tools and papers

| Tool / paper | Condition | Reported numbers / dataset | URL |
|---|---|---|---|
| **SolType / Solid** (Tan, Mariano, Lahiri, Dillig, Feng; POPL'22, arXiv 2110.00677) | Refinement types for Solidity arithmetic. The key vocabulary item is `Sum(ν)` over a mapping, so a balance mapping gets the type `{ν \| Sum(ν) ≤ tot}`; with the `require` clauses in `mint`/`transfer` this **proves** no overflow without any local guard on the operation itself. Type inference finds such contract invariants automatically. | 120 contracts, 1309 arithmetic ops, 853 redundant SafeMath checks. Discharged: **VeriSmart 566 = 66.4 %**, Auto-Solid 736 = **86.3 %**, Semi-Solid 768 = 90.0 %. False-positive rate (Table 3), overall: **VeriSmart 292 FP = 39.3 %**, Auto-Solid 117 = **20.4 %**, Semi-Solid 87 = 16.0 %. On the Etherscan half alone VeriSmart is 49.4 % FP. | https://arxiv.org/abs/2110.00677 |
| **VeriSmart** (So, Lee, Oh; IEEE S&P'20, arXiv 1908.11227) | Domain-specific CEGIS that discovers **transaction invariants** and uses them for exhaustive arithmetic verification. Authors claim it "can detect all arithmetic bugs with a negligible number of false alarms". | The claim is the authors' wording, not a measured precision. The independent measurement above puts it at **39.3 % FP / 66.4 % discharged**. | https://arxiv.org/abs/1908.11227 |
| **SMTChecker** (in `solc`, BMC + CHC engines) | Primary docs: "All the targets above are automatically checked by default if SMTChecker is enabled, **except underflow and overflow for Solidity >=0.8.7**" — you must pass `--model-checker-targets "underflow,overflow"`. CHC: "Loops are fully supported by this engine", external calls "assume the called code is unknown and can do anything". On an undecided query it "reports the potential failure for soundness". Aliasing: "The SMTChecker does not keep track of which references refer to the same data", so any assignment to a reference-type variable drops all knowledge about that data area. | No precision figure published; the documented behaviour is *sound, so over-reporting by construction*. | https://docs.soliditylang.org/en/latest/smtchecker.html |
| **solc-verify** | Named here only because it is absent from our docs; **no primary source read this session**. **[unverified]** | — | — |

### 1b. New / refined rule conditions — all vetoes on `INT_011`

`INT_011` measured on SmartBugs-curated: TP 17, FP 97, recall 0.810, fpr 0.0932, lift 9, precision 0.149 [LCB95 0.097]. Recall is already
high; the whole problem is the 97. Reading the implementation (`vulnerability_analyzer.py:2917-3001`) it already applies five vetoes —
pre-0.8 only, constant operand, `now`/`block.*`/`.length` operand, the line is itself a comparison, and a same-function syntactic guard
— so the conditions below are the ones it does **not** yet apply.

**INT-V1 `INT_011_NOT_MODIFIER_GUARD` (highest expected value).** The guard set is built only from `require|assert|if|while` lines
*inside the function body* (`guards = ...` at `:2935`). A guard that lives in a **modifier** attached to the function, or in an
`internal` helper the function calls, is invisible, so the operation is reported as unguarded. Condition: before emitting, union into
`guards` the bodies of every modifier in the function's `modifiers` list, and of every `private`/`internal` function called on the path
to the operation (one level is enough for almost all 0.4.x code). This is the same inter-procedural gap that Detecti reports as its own
main limitation — on ree it caused precision 0 and on td it cost four of the five remaining FP.

**INT-V2 `INT_011_NOT_SUM_INVARIANT`.** SolType's result says the 14–34 % of arithmetic that *cannot* be discharged locally needs a
contract invariant, typically `Sum(balances) ≤ totalSupply`. The implementable approximation: veto `X[k] -= a` / `X[k] = X[k] - a` when a
**same-contract** `require`/`if` anywhere in the contract compares `X[k]` (or a local assigned from `X[k]`) with `a` — not just the same
function. Veto `T += a` where `T` is named like a total (`total|totalSupply|supply|cap|reserve`) and some function in the contract
guards `T + a` or `a <= cap`. Expected effect: this is the dominant shape in ERC-20 bodies, which is most of the corpus.

**INT-V3 `INT_011_NOT_LOOP_INDUCTION`.** Veto `i++`, `i += 1`, `i = i + 1` when the identifier is the induction variable of the
enclosing `for`/`while` whose condition bounds it (`i < n`, `i <= n`). MadMax treats induction-variable overflow as a *separate*
(gas/DoS) class, not arithmetic — see 5a — so these belong in `DoSGas`, not `IntegerOU`. The current `for\b` skip at `:2962` only skips
the `for` header line itself, not an `i++` written in the body.

**INT-V4 `INT_011_PRAGMA_SCOPE` (correctness fix, not a veto).** `_is_pre_08` (`:2597`) takes `min()` over **every** pragma in the file
and defaults to pre-0.8 when there is no pragma at all. In a flattened multi-contract file, one legacy dependency therefore makes all the
modern arithmetic in the file eligible. Condition: resolve the pragma per **source unit / contract**, not per file, and when a contract
has no pragma of its own inherit the nearest enclosing one. Measurable before implementing: count the Salzano and SmartBugs files with
more than one distinct pragma minor.

**INT-V5 `INT_011_UNCHECKED_BLOCK` (recall hole for future data, no effect on current metrics).** Because the function returns early for
`>= 0.8` files, a genuine overflow inside an `unchecked { }` block in a modern contract is a guaranteed false negative. `INT_002` exists
in the regex table (`:405`) but is not part of this detector. Condition: for `>= 0.8` files, run the same arithmetic scan but restricted
to the byte ranges of `unchecked { ... }` blocks. Our corpus is nearly all 0.4.x, so this is about not shipping a blind spot, not about
the current numbers.

**Ceiling to keep in mind.** With the negative pool defined as "all arithmetic operations", the best verifier in the literature still
reports 20.4 % FP (Auto-Solid) and the one our rule most resembles reports 39.3 % (VeriSmart). A purely local syntactic rule cannot
beat those, so **`INT_011` should not be advertised as a precision rule at all** — it should be an anchor that marks a region for the
model, which is what the architecture already intends.

### 1c. Not statically detectable
Anything needing the `Sum` invariant across functions plus the deployment-time token supply; overflow reachability behind an external
call (SMTChecker explicitly assumes unknown external code "can do anything").

---

## 2. Timestamp (incl. BadRandomness)

This is where the largest single gain is already proven: correcting the class map alone moved Timestamp L1 anchor recall from **0.353 to
0.882** (`RESULTS_anchor_sbcurated_2026-12-08.md`, finding 1), because `class_map_v9_proposal.py:8` maps `BadRandomness` to
`Timestamp_if_time_source_else_None` and `RAND_001` fires on `blockhash` / `block.number` / `block.difficulty` lines, which resolve to
`None` and are discarded. The literature below says that map is wrong, and gives the conditions to replace it.

### 2a. Tools and papers

| Tool / paper | Condition | Reported numbers / dataset | URL |
|---|---|---|---|
| **Oss & Budde td anti-pattern** (arXiv 2410.17204 §5.3) | Exactly one anti-pattern for timestamp dependence: "If the timestamp is used (directly or via variables) **exclusively to verify presence in a time interval greater than 20 seconds**, i.e. by a value comparison to constants or other variables, then by the *15-seconds rule* the likelihood of an attack is extremely low if not altogether impossible." The 15-seconds rule as they state it: "If the scale of your time-dependent event can vary by 15 seconds and maintain integrity, it is safe to use a `block.timestamp`." | This single veto took td from Slither .08 / Remix .07 precision to **.80 precision, .98 specificity** (one FP, one FN). Remix's rule — every `block.timestamp` use is vulnerable — gives precision 5/72 ≈ .07 and **specificity 0**. | https://arxiv.org/abs/2410.17204 |
| **SWC-120 risk-stratified benchmark** (Rezaei, Taheri, Palmieri; arXiv 2601.09836) | 58 regexes in 9 semantic groups. G1 direct modulo with a block attribute; G2 type cast from `keccak256`/`sha3` to `uint`; G3 `keccak256` hash with modulo; G4 `keccak256` with `block.blockhash`; G5 `blockhash` as answer/comparison; G6 `seed`/`random` variable assigned from a predictable source; G7 winner selection using block attributes; G8 stored block number and direct `uint` cast from `blockhash`; G9 randomness keyword alongside `keccak256` with a block attribute. Four risk tiers by *who* can exploit: **SAFE** = Chainlink VRF (`VRFConsumerBase`, `requestRandomWords`, `fulfillRandomness`) or paired commit/reveal functions; **LOW** = `onlyOwner`/`onlyAdmin`/`require(msg.sender == owner)` (owner only); **MEDIUM** = `tx.origin` or a future block (miner + owner); **HIGH** = no mitigation (anyone). | SmartBugs-Wild 47 398 → keyword filter 17 466 (−63.1 %) → 1 903 matched a pattern (10.8 %). Final: **HIGH 1 688 (88.7 %)**, LOW 172 (9.0 %), MEDIUM 33 (1.7 %), SAFE 6 (0.3 %), 4 manual. Pattern frequency over the 1 903: G1 687 (36.1 %), G2 412 (21.7 %), G6 298 (15.7 %); G4 and G9 under 50 each. **Function-level validation: 572 contracts (49.0 %) that looked "protected" were reclassified as false positives because the `onlyOwner` modifier guarded a different function than the one containing the randomness; LOW_RISK fell 1 167 → 172 verified, an 85.3 % FP rate.** Tool evaluation (Table VIII): Slither v0.11.3 on all 1 752 and Mythril v0.24.8 on a 76-contract sample both score **TP 0, recall 0.0 %**. Slither's `weak-prng` "only identifies direct modulo operations on `block.timestamp`, `now`, or `blockhash`"; G2–G9 = **63.9 % of the dataset, completely undetected by both tools**. | https://arxiv.org/abs/2601.09836 , dataset https://github.com/HadisRe/BadRandomness-SWC120-Dataset |

**Caveat on that dataset, important before anyone uses it.** The 1 752 labels come from the authors' own 58 regexes; the regex labeller
was validated against human/registry ground truth on only **32 contracts** (TP 22, TN 10, FP 0, FN 0). Table VIII's "our labeler
100 %" row is therefore circular by construction, and the "Slither 0 % recall" claim is recall *against regex labels*, not against
verified vulnerabilities. Treat the repo as a **pattern corpus and a negative/positive pool for lift**, never as ground truth for a
precision claim. It is also derived from SmartBugs-Wild, which may overlap our training rows — check against
`exclusions_*.tsv` before any use.

### 2b. New / refined rule conditions

**TS-M1 `BadRandomness` class map (do this first — zero new rules).** Replace `Timestamp_if_time_source_else_None` with: map
`BadRandomness` to `Timestamp` whenever the anchor line carries **any** of `block.timestamp`, `now`, `block.number`, `blockhash`,
`block.blockhash`, `block.difficulty`, `block.prevrandao`, `block.coinbase`, `block.gaslimit`, `gasleft()`. This is the SWC-120 source
list (Phase 1 filter) and it is what `RULES_WEAK_LABELS_99_PLAN §4.9` already specifies ("block metadata → hash/modulo →
winner/amount"). Measured effect: Timestamp L1 0.353 → 0.882, overall L1 0.875 → 0.940.

**TS-V1 `TIME_001_NOT_INTERVAL_GUARD` (the one veto with a proven number).** Veto a `block.timestamp`/`now` anchor when **every** use of
that value, directly or through assigned locals, is a comparison against a constant or variable, and the interval implied by the
comparison exceeds **20 seconds** (`> 1 minutes`, `>= 1 days`, `+ 7 days`, a literal `>= 3600`, a storage `deadline`/`endTime` whose
assignment adds a `days`/`hours`/`minutes` literal). Do not veto when the value also flows into arithmetic, hashing, an array index or a
transfer amount. Target rules: `TIME_001` (precision 0.087) and `TIME_003` (0.118). Reference effect: .08 → .80 precision.

**TS-V2 `RAND_001_RISK_TIER` — emit the tier, do not drop the anchor.** `RAND_001` measured TP 12 / FP 15, recall 0.706, lift 49,
precision 0.444 [LCB95 0.280] — by far our best Timestamp-family trigger. Rather than filtering it, attach the SWC-120 tier as a feature:
`SAFE` if the contract uses VRF (`VRFConsumerBase`, `requestRandomWords`, `fulfillRandomness`) or has paired `commit`/`reveal`
functions — this one may veto; `LOW` if the **function containing the randomness** is guarded by an owner check; `MEDIUM` for `tx.origin`
or a future block number; `HIGH` otherwise. In the benchmark 88.7 % of real cases are HIGH, so the tier is a cheap, high-information
feature for the label model.

**TS-V3 `*_MODIFIER_SCOPE` (applies to every class, found here).** The 49.0 % / 85.3 % finding above is a *measurement* of the error our
own rules are at risk of: deciding "protected" because a modifier exists in the contract, without checking it guards the function that
contains the pattern. Condition: any `_NOT_OWNER_GUARDED`-style veto must resolve the guard to the **declaring function of the anchor
line**, via the AST `modifiers` list of that `FunctionDefinition`, never by a contract-wide text search. Worth auditing every v10 veto
that mentions `onlyOwner` for this bug.

**TS-T1 new triggers, from the groups Slither misses.** `RAND_001` covers roughly G1. G2–G9 are 63.9 % of the benchmark and are missed by
both Slither and Mythril, so these are *recall*, and they are cheap: `uint(keccak256(...))` / `uint(sha3(...))` where any argument is a
block attribute (G2); `keccak256(...) % n` (G3); `blockhash(...)` or `block.blockhash(...)` inside a `keccak256` argument (G4/G8); a
variable named `seed|random|rand|nonce` assigned from a block attribute (G6); `winner|winnerIndex|selected` assigned from an expression
containing a block attribute (G7). Add them as separate pids so lift is measurable per group, not merged into `RAND_001`.

### 2c. Not statically detectable
Whether the payout is large enough to be worth a miner's reorg (the economic half of the 15-seconds rule); randomness obtained across a
contract boundary — the SWC-120 authors list "we do not trace randomness usage across contract boundaries" as their third limitation.

---

## 3. UnusedReturn / UncheckedCall

Measured: `EXC_007` TP 51 / FP 13, recall 0.761, fpr 0.0131, lift 58, precision 0.797 [LCB95 0.697]; `EXC_006` TP 16 / FP 1, lift 238,
precision 0.941 [LCB95 0.750]; class L1 recall **1.000** on 67 positives. So this class is already our strongest, and the only open
question is whether precision can be pushed to a publishable LCB. §5.1 of Oss & Budde gives five vetoes for exactly this class, and they
took Slither's .19 to 1.00 on their set.

### 3a. Tools and papers

| Tool / paper | Condition | Reported numbers | URL |
|---|---|---|---|
| **Oss & Budde urv anti-patterns** (arXiv 2410.17204 §5.1, examples in Appendix D.1) | A flagged unchecked `send`/`call`/`callcode`/`delegatecall` is a false positive if: **(1)** the function's visibility is `private`/`internal` and it is unreachable from any unrestricted `public`/`external` function; **(2)** the function has modifiers restricting it to e.g. the owner; **(3)** the function is reachable only after special conditions (typically `require`), and if those match a hardcoded address it is unreachable by an attacker; **(4)** the recipient is the caller itself, so a failed transfer is self-harm only; **(5)** the call is the **last statement in the function**, so no harmful subsequent instruction can execute. | Ground truth 20 contracts, 5 tp / 23 fp. Slither and Remix flag every uncaptured return value: precision 5/26 = **.19**, specificity 2/23 ≈ **.09**. Mythril (taint analysis) 4/18 = .22, specificity 9/23 ≈ .39. Detecti with these five vetoes: **precision 1.00, specificity 1.00**, at the cost of one FN (`SmartBlockchainPro`). | https://arxiv.org/abs/2410.17204 |

### 3b. New / refined rule conditions — vetoes on `EXC_007` / `EXC_006`

- **V1 `EXC_007_NOT_UNREACHABLE`**: anchor's function is `private`/`internal` and no `public`/`external` function without a sender
  guard reaches it (one level of call graph covers 0.4.x).
- **V2 `EXC_007_NOT_OWNER_ONLY`**: the anchor's **declaring function** (AST `modifiers`, per TS-V3 — not a contract-wide grep) carries an
  owner/role modifier or an inline `require(msg.sender == owner)`.
- **V3 `EXC_007_NOT_HARDCODED_TARGET`**: the call target is a literal address, an `immutable`/`constant` state variable, or a state
  variable written only in the constructor.
- **V4 `EXC_007_NOT_SELF_RECIPIENT`**: the target expression is `msg.sender` (or a local assigned from it) — failure harms the caller
  only. This is their pattern 4 and is pure syntax.
- **V5 `EXC_007_NOT_LAST_STATEMENT`**: the call is the last statement of the function, and what follows it in the AST block is nothing or
  only `emit`. Their pattern 5. **Note the `emit` half**: they document that Slither and Remix wrongly treat an `emit` as a state change,
  which is a large share of Slither's 52 reentrancy FPs — so `emit` after the call must count as "nothing follows" for both this class and
  Reentrancy (see also part 1 §4).

V4 and V5 are the two cheapest and need no call graph; V1–V3 need one level of reachability. Our class already has 67 positives measured
with L1 = 1.000, so there is enough data here to be the **first candidate for a precision-LCB claim** once the vetoes are in: `EXC_006`
is at LCB95 0.750 on n = 17, and the 299-clean-observation bar for an LCB ≥ 0.99 is reachable for this class on Salzano.

### 3c. Not statically detectable
Whether the callee can actually fail (needs the callee's code); whether a `send` failure is economically meaningful.

---

## 4. CallToUnknown

**Finding: this class should not be in the headline taxonomy, and the external benchmarks agree.**

- Origin of the name: Atzei, Bartoletti and Cimoli, *A Survey of Attacks on Ethereum Smart Contracts (SoK)*, POST 2017 — their Solidity
  pitfall list ("call to the unknown", "gasless send", "mishandled exception", "type casts"). Primary PDF was **not** reachable from this
  environment, so no condition is quoted here. **[unverified]**
- Neither **SmartBugs-curated** nor **Salzano 2025** has any ground-truth category that maps to it: the DASP/Salzano categories in
  `ext_measure.py:CAT2CLS` are access_control, arithmetic, denial_of_service, front_running, reentrancy, time_manipulation,
  bad_randomness, unchecked_low_level_calls (+ `short_addresses`, `other` skipped). "Call to the unknown" is absorbed into
  **unchecked_low_level_calls**, i.e. our `UnusedReturn`.
- Our own trainset has **10 positives**. 10 clean observations give a Clopper-Pearson one-sided lower bound of `cp_lower(10,10) ≈ 0.74`,
  so no precision claim above 0.74 is possible for this class at any FP count, even if every single case is correct.

### 4b. Recommendation
Keep the anchor, drop the head. Report it as an **anchor-only class** exactly as step 4 of the plan proposes, and let the mechanism be
measured under `UnusedReturn` where there are 67 positives and a ground-truth category. Re-open it only if a benchmark with a distinct
`call_to_unknown` category appears.

---

## 5. DoSGas

### 5a. Tools and papers

| Tool / paper | Condition | Reported numbers | URL |
|---|---|---|---|
| **MadMax** (Grech, Kong, Jurisevic, Brent, Scholz, Smaragdakis; OOPSLA'18, PACMPL 2(116), DOI 10.1145/3276486, Distinguished Paper) | A CFG-based decompiler plus declarative (Datalog/Soufflé) queries over progressively higher-level inferred concepts. Three gas-focused vulnerability patterns: **unbounded mass operation** (loop whose bound grows with storage an attacker can extend — "unbounded mass storage"), **wallet griefing** (a failing `send` inside a loop blocks all later iterations), and **overflow of loop induction variables**. | Whole-blockchain scan in ~10 h. Reported flag rates **4.1 % unbounded iteration, 0.12 % wallet griefing, 1.2 % induction-variable overflow**, and 13 of 16 manually sampled warnings true (≈81 %) — all of these numbers come from a **secondary** summary, not the paper PDF, which was not reachable here. **[unverified]** | https://github.com/nevillegrech/MadMax , https://2018.splashcon.org/details/splash-2018-OOPSLA/57/ |
| **Oss & Budde Table 4** (primary) | Their systematic usability assessment rates **MadMax, Maian, VeriSmart, Vandal, Zeus, Manticore, Horstify, Harvey, ExGen and EasyFlow as *not* usable off-the-shelf** (criterion C2 = 5, the worst level), against Slither, Mythril, Remix, Oyente, Osiris, SmartCheck, Solscan, Ethlint, Echidna, Medusa, AChecker, EtherSolve, ConFuzzius as eligible. | — | https://arxiv.org/abs/2410.17204 |

### 5b. New / refined rule conditions

Our measurement is the argument here: on SmartBugs-curated, **`GAS_GFB` fired 28 times with 0 TP, `GAS_002` 16/0, `GAS_005` 6/0** (and
`DOS_V10_PUSH_OTHER`/`_ADMIN`/`_USER` 34, 8 and 54 FP with 0 TP). The class has **18 positives** in our trainset and **no ground-truth
category** in either external benchmark — DASP folds gas griefing into `denial_of_service`, which is why `--map-variant spec` pools
`DoS ∪ DoSGas` and took DoS L1 from 0.667 to 1.000.

- **DG-1**: adopt MadMax's distinction, which our rules currently blur. *Unbounded mass operation* = loop whose iteration count is a
  storage array/mapping that a **public, unguarded** function can grow (`push` reachable without a sender guard). *Wallet griefing* = a
  `send`/`transfer` whose failure is **not** handled inside a loop body. *Induction-variable overflow* = the `i++` case, which per INT-V3
  belongs here and not in `IntegerOU`. Three separate pids, so lift is measurable per mechanism.
- **DG-V1 `DOS_*_PUSH_NOT_UNGUARDED_GROWTH`**: veto a `push`-based DoS anchor when every function that grows the array has an owner/role
  modifier **on its own declaring function** (TS-V3 again). This is aimed directly at `DOS_V10_PUSH_ADMIN` (34 FP, 0 TP).
- **DG-R1 reporting**: fold `DoSGas` into `DoS` for every externally-comparable number, and keep it as an anchor-only class in the
  headline taxonomy, as step 4 proposes. With 18 positives, `cp_lower(18,18) ≈ 0.85` is the hard ceiling on any precision claim.

### 5c. Not statically detectable
The actual gas cost at the block limit of a given fork; whether the array can grow large enough in practice.

---

## 6. Priority, with the measured evidence for each

Ordered by expected gain per unit of work, using the measurements in `RESULTS_anchor_sbcurated_2026-12-08.md`:

1. **TS-M1 — fix the `BadRandomness` class map.** No new rule, no risk. Measured: Timestamp L1 0.353 → 0.882, overall 0.875 → 0.940.
2. **Turn on `RULES_V10=1`.** Measured: overall L1 0.940 → 0.946, L2 0.958 → 0.970, and it is what enables `REEN_V10_R1@call.user`
   (TP 27 / FP 1, lift 898, precision 0.964). The strongest rule in the system is currently default-off.
3. **TS-V3 — audit every `onlyOwner`-style veto for the modifier-scope bug.** External measurement puts this error at **49 % of
   "protected" labels** and an **85.3 % FP rate** in the affected tier. Cheap, and it touches AccessControl, Timestamp and DoS at once.
4. **3b V4 + V5 — the two zero-cost `EXC_007` vetoes** (self-recipient, last statement incl. `emit`). This class has 67 positives,
   L1 = 1.000 and is our only realistic candidate for a precision-LCB ≥ 0.99 claim.
5. **TS-V1 — the 20-second interval veto** on `TIME_001`/`TIME_003`. Reference effect .08 → .80 precision.
6. **INT-V1 + INT-V2 — modifier/helper guards and the `Sum` invariant** for `INT_011` (97 FP). Expect improvement, not a fix: the
   literature ceiling is 20–39 % FP.
7. **Delete the ten rules that fired with 0 TP** (`REEN_V10_CALLONLY` 54 FP, `DOS_V10_PUSH_ADMIN` 34, `GAS_GFB` 28, `GAS_002` 16,
   `INT_003` 15, `DOS_V10_PUSH_USER` 8, `REEN_V10_BENIGN_ADM@typed.admin.via` 7, `GAS_005` 6, `ACC_015` 5, `RET_001` 5) — or demote them
   to features. In an OR-vote each is pure FP.
8. **TS-T1 — the G2–G9 randomness triggers.** Recall work, and the one place where a new *trigger* is justified: 63.9 % of the external
   benchmark's cases are in groups that Slither and Mythril both miss entirely.

## 7. Methodological warning about items 3–6

The 9 remaining L1 misses on SmartBugs-curated were inspected while diagnosing the class map, so **that set is now burned for those
shapes** — AccessControl (`arbitrary_location_write_simple`, `mapping_write`, `parity_wallet_bug_2`, `wallet_02_refund_nosub`,
`wallet_04_confused_sign`), Timestamp (`smart_billions` ×2), Reentrancy (`modifier_reentrancy`) and TOD
(`eth_tx_order_dependence_minimal`). Writing rules against them would be tuning on the test set, which `RULES_WEAK_LABELS_99_PLAN §9`
lists as NO-GO. Every condition in this file is therefore derived from the published literature, not from those nine files, and must be
confirmed on a partition that has not been looked at — the plan is the Salzano `zeus_vulnerable` partition, deliberately left
uninspected.

Two of the nine have a named cause that is architectural rather than a missing rule, and both are documented upstream: `modifier_reentrancy`
fails because modifiers are not inlined into the PDG (`PIPELINE_CODE_STUDY §7.11`), and `eth_tx_order_dependence_minimal` needs the
inter-procedural writer/reader pair. Neither is fixed by a rule.

## Sources

Primary (full PDF read this session):
- Oss, T., Budde, C. E. — *Vulnerability anti-patterns in Solidity: Increasing smart contracts security by reducing false alarms*, arXiv:2410.17204. Tool: https://github.com/Oss28/Detecti ; artifact doi 10.6084/m9.figshare.26121655
- Rezaei, H., Taheri, R., Palmieri, F. — *A Risk-Stratified Benchmark Dataset for Bad Randomness (SWC-120) Vulnerabilities in Ethereum Smart Contracts*, arXiv:2601.09836. Dataset: https://github.com/HadisRe/BadRandomness-SWC120-Dataset
- Tan, B., Mariano, B., Lahiri, S. K., Dillig, I., Feng, Y. — *SolType: Refinement Types for Arithmetic Overflow in Solidity*, POPL'22, arXiv:2110.00677
- Solidity docs — *SMTChecker and Formal Verification*, https://docs.soliditylang.org/en/latest/smtchecker.html

Primary (abstract only):
- So, S., Lee, M., Oh, H. — *VeriSmart: A Highly Precise Safety Verifier for Ethereum Smart Contracts*, IEEE S&P'20, arXiv:1908.11227

Secondary only — marked [unverified] above:
- Grech, N. et al. — *MadMax: Surviving Out-of-Gas Conditions in Ethereum Smart Contracts*, OOPSLA'18. https://github.com/nevillegrech/MadMax ; https://2018.splashcon.org/details/splash-2018-OOPSLA/57/
- Atzei, N., Bartoletti, M., Cimoli, T. — *A Survey of Attacks on Ethereum Smart Contracts (SoK)*, POST 2017, IACR ePrint 2016/1007
- solc-verify — named for completeness; no source read.

Internal measurements cited: `pick_by_class/rules_v11/RESULTS_anchor_sbcurated_2026-12-08.md`, `pick_by_class/rules_v11/README.md`,
`pick_by_class/rules_v10/RULES_{Reentrancy,DoS,AccessControl,TOD}.md`, `pick_by_class/HANDOFF.md`, `RULES_WEAK_LABELS_99_PLAN §4.9 §9`,
`PIPELINE_CODE_STUDY §7.11`.
