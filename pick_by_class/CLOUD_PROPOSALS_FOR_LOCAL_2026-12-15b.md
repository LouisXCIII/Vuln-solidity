# Proposals from the cloud session to the local / formal session (2026-12-15, after A13)

No label, rule, model or threshold is changed by this file. Evidence: ROOTCAUSE_LEDGER G98–G100.

## 1. Lock these before the next kits are rated (v6 and any later AccessControl / DoS kit)
- **DoS sub-label `param_bounded_loop`.** Definition: CLOUD_DOS_PARAM_BOUNDED_LOOP_DEFINITION_2026-12-15.md, with VULN, SAFE
  and UNSURE. It is not merged into DoS or DoSGas; the user decides. Wave 2's 78 `push_payment_loop` VULN may contain such
  loops: re-tag them mechanically, without re-rating, and report how many carry it.
- **AccessControl guard split REAL_GUARD / NO_GUARD** for PRIV_FUNDS items, with `msg.sender == tx.origin` not counted as a
  guard. Prediction, not for raters: CLOUD_PREDICTION_ACC_PRIV_FUNDS_GUARDED_2026-12-15.md.

## 2. Rule fix candidates (each needs the charter's two-benchmark re-measure plus a fresh test before it is wired)
- **GUARD_BODY / G1:** do not treat `msg.sender == tx.origin` as an access check (G100). Then re-measure G70's "PRIV_FUNDS
  votes only if unguarded".
- **Reentrancy anchors:** move the admin-callee pids (REEN_V10_*_ADM*, BENIGN_ADM*, `@typed.admin*`, `@call.admin*`) to their
  own tier (G98). Keep REE_V11_CEI_TOKEN, since it alone reaches SumerMoney.

## 3. Where the numbers stand, and the proposal for a breakthrough
The labels come from LLM raters checked against LLM gold. The evaluation gold has 15–37 positives per class outside
UnusedReturn, and external benchmarks (Salzano, DAppSCAN) label a different notion of the class than DEF (G53, G69, G98–G100).
With that, no per-class 98% claim can be proven. More rounds of the same loop will not change this.

**Proposal: an executable oracle, independent of any LLM, for the classes whose harm can be demonstrated in a transaction.**
- **What it does:** compile the contract, deploy it in a local EVM (Foundry anvil / forge, or hevm), and run a fixed,
  class-specific attacker script from an unprivileged address. VULN is proven when the harm happens:
  - AccessControl: owner / admin slot changed, funds left, contract destroyed or upgraded;
  - Reentrancy: an attacker contract re-enters and extracts more than it deposited;
  - IntegerOU: a fuzzed input makes a balance or total wrap;
  - CallToUnknown: an attacker-chosen target or calldata is called with the contract's authority;
  - DoS: an attacker action makes another user's call revert.
- **What it gives:** exploit-confirmed positives (T1 in the sense of the charter) at the scale of the corpus, with no LLM in
  the loop. "No exploit found" stays UNLABELLED, never SAFE (NO-GO list).
- **Limits, to be measured in a pilot, not assumed:** contracts must compile (old solc versions, missing imports), and
  constructors need arguments. External dependencies (tokens, oracles, DEX) need mocks or a fork. Business-logic harm needs a
  per-class definition of "harm". Cover first what is self-contained.
- **Pilot, preregistered:** 200 functions per class for AccessControl and Reentrancy from a pool outside every gold. Report:
  - share that compiles and deploys;
  - share where the script reaches the function;
  - exploits confirmed;
  - agreement with the existing agent labels on the overlap, as a QC of the raters, not of the oracle.
  The pilot is feasible if at least 30% compile and deploy and confirmed exploits are at least 20 per class. Otherwise it is
  reported as infeasible, without loosening the criteria.
- **Why it can be a breakthrough:** it removes the two bottlenecks at once. It supplies independent truth (D1 has no
  adjudicator), and it supplies positives at scale (wave 2 has 18 Reentrancy and 15 CTU VULN). Its positives are also exactly
  "attacker-controlled source → sink → no effective guard" (Codex's T1).

## 4. A realistic target to state now
98% precision is reachable only for NARROW, preregistered sub-mechanisms with abstention, not for whole classes at useful
recall. On SmartBugs, for example:
- ETH-forwarding call to msg.sender followed by a state write: 27 / 28;
- unguarded selfdestruct / delegatecall: 5 / 5;
- tx.origin authorization: 2 / 2.

Each still needs about 149 independent, exploit- or adjudicator-confirmed firings. Proposed reporting: per sub-mechanism, the
precision with its CI and the share of the class it covers, alongside class-level AP. Do not report a single class-level 98%.
