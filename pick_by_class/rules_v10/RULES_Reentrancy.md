# RULES v10 — Reentrancy (draft 1, 2026-12-07)

Status: specification only. Nothing implemented yet. All new rules go into `vulnerability_analyzer.py` behind `RULES_V10=1` (default off);
with the flag off the analyzer is byte-for-byte the v9 analyzer.

## 1. Definition used for labels

A function F is **reentrancy-vulnerable** when all of the following hold:

1. **Entry.** F is externally reachable: it is `public`/`external`, or an internal function called from one (the finding is reported at the
   external entry and at the internal function that contains the call).
2. **Control transfer.** Some path through F, including internal callees up to depth 3, executes an **external interaction that can hand
   control to an untrusted contract**:
   - low-level `call` with value or arbitrary data, `call.value(...)()`;
   - ETH helpers that forward all gas: `Address.sendValue`, `safeTransferETH`, `_sendEther`-style wrappers around `call`;
   - token operations with receiver hooks: ERC721 `safeTransferFrom` / `_safeMint`, ERC1155 `safeTransferFrom` / `safeBatchTransferFrom` /
     `_mint`, ERC777 `send` / `transfer`, and ERC20 `transfer`/`transferFrom` **when the token address is not a constant/immutable of a known
     hook-free token** (it may be ERC777 or a malicious token);
   - calls to an interface/contract whose address comes from a parameter, from `msg.sender`, or from mutable storage (adapters, pools,
     strategies, oracles, routers).
3. **Stale state.** After that interaction (on the same path) F, or a callee, **writes a state variable that F (or its guards) read before
   the interaction**, or burns/mints/updates balances or accounting that the interaction depends on (checks-effects-interactions violated).
4. **No effective guard.** F (and every external entry reaching the call) has no reentrancy lock: OpenZeppelin `nonReentrant`, a custom
   mutex modifier or a manual lock (`require(!locked); locked = true; ... locked = false`).

**Not reentrancy (negative examples):**
- `transfer` / `send` with the 2,300-gas stipend (SWC-107 notes they are not reentrancy vectors; gas-cost changes are out of scope here);
- interaction with a constant/immutable target that is a well-known hook-free contract (WETH, USDC, USDT);
- all state updates happen before the interaction (CEI respected), even if the function has an external call;
- the only state written after the call is unrelated to what was read before it (e.g. an event counter, `lastUpdated` timestamp).

## 2. Rules (pattern ids)

| id | Kind | Trigger | Tier intent |
|---|---|---|---|
| REEN_V10_CEI | single-function CEI violation | conditions 1–4 with the read and the write in F or its callees | label candidate |
| REEN_V10_XFN | cross-function | the state written after the interaction in F is read by another public function G with no shared lock | label candidate |
| REEN_V10_HOOK | token-hook reentrancy | the interaction is an ERC721/1155/777 hook call and condition 3 holds | label candidate |
| REEN_V10_RO | read-only reentrancy | a `view` function returns a value computed from state that is temporarily inconsistent during an interaction in another function | **anchor only** |
| REEN_V10_ENTRY | entry propagation | report the external entry function when the vulnerable call sits in an internal callee | anchor (and label if the callee fires) |

## 3. Evidence from the dev split (baseline v9, `baseline_v9/cases_Reentrancy_dev.md`)

- 35 positives missed. Interaction kinds: external protocol call 17, ERC20 10, NFT callback 6, transfer/send 4, ETH helper 3; **low-level
  call 0**; 8 cases have the interaction only in an internal callee, 3 more are 1–2 statement wrappers (`withdraw` → `_withdraw`).
- 54 negatives fired (REEN_024), 47 of them contain a low-level call: the rule keys on the call, not on CEI.
- One positive (popcorn `deposit`) carries `nonReentrant`: the bug is reached through the `takeFees` modifier and an external adapter
  (cross-contract). Condition 4 would reject it; REEN_V10_RO/XFN must cover such cases as anchors, and the case is documented as a known
  limitation.

## 4. Sources

- SWC-107 (Reentrancy) and its test cases in `external_benchmarks/raw_downloads/swc_registry`.
- OWASP SC Top 10 2025, SC05 (Reentrancy), including the cross-function and read-only variants (`OWASP_TAXONOMY_PLAN.md`).
- Messi-Q expert patterns (callValueInvocation, balanceDeduction, zeroParameter, modifier constraint) — used as negative-condition ideas only;
  their `onlyOwner ⇒ safe` shortcut is NOT adopted (owner-gated functions can still be reentered through a hook the owner triggers).
- `reentrancy_definition.py` and `labeling/definitions_R1H.json` (project definitions).
- Real incidents before 2025 in the trainset (DeFiHackLabs T1 rows: Conic 2023-07 read-only, Libertify 2023-07, XSDWETHpool 2023-09,
  NFTTrader 2023-12 ERC721 callback, Game 2024-02) and audit findings (Code4rena popcorn, amphora, phi; Sherlock buffer, …).

## 4b. How existing static tools define it (read from source, external_benchmarks/rule_sources/ + Slither 0.11.6 local)

| Tool | Interaction considered reentrant | Stale-state condition | Guard handling | What we take |
|---|---|---|---|---|
| Slither `reentrancy-eth` / `-no-eth` / `-benign` / `-events` | every low-level call except `staticcall`; every **non-static** high-level call unless the destination variable is marked non-reentrant; `-eth` additionally requires ETH sent | variable **read before** the call and **written after** it (`reads_prior_calls` ∩ `written`); `-benign` = written after but not read before; cross-function: the variable is also used in another reentrant function | only by modifier **name** `nonReentrant` (TODO in their code: compare by hash) | read-before/write-after condition; benign vs harmful split; cross-function via shared variables |
| Slither `token-reentrancy` | ERC777/ERC1363-style token calls with hooks | — | — | hook list |
| Wake `reentrancy` | external call whose **target address is traced** (data flow) to its source; constant/immutable/`this`-derived addresses are **safe** | state modified after the call on the CFG | statement must be publicly executable by an EOA; nonReentrant still a TODO | **address-source tracing** to separate trusted targets (cuts our 47 low-level-call FPs where the target is fixed) |
| Aderyn `reentrancy_state_change` | external call sites on its CFG | any state change after the call | `non_reentrant_not_first` (low): nonReentrant must be the first modifier | modifier-order check as a note |
| Semgrep (Decurity) | **incident-specific** patterns: `_checkOnERC721Received`, `tokensReceived`, ERC677 `callAfterTransfer`, Compound `borrowFresh` (`doTransferOut` before `accountBorrows` update), Curve `get_virtual_price` without `withdraw_admin_fees` check, Balancer `getRate`/`getPoolTokens` without the vault reentrancy check, unprotected Uniswap callbacks | encoded per incident | encoded per incident | a set of narrow, high-precision **REEN_V10_KNOWN_*** rules (read-only reentrancy for Curve/Balancer, callback protection) |
| Securify2 | `reentrancy-no-eth`, `reentrancy-benign` (Datalog, "no write after call") | — | — | confirms the same split |
| Messi-Q | `call.value` only | balance deducted after transfer | `onlyOwner` ⇒ safe | not adopted except zero-value call ⇒ safe |

Consequences for the v10 design:
- The interaction set is the union of Slither's (non-static calls) and the hook list, but **filtered by Wake-style address-source tracing**: a call
  whose target is a constant, an `immutable`, `address(this)` or a contract created by this contract is not a reentrancy entry point.
- The stale-state condition is Slither's read-before/write-after, extended to callees (our PDG interprocedural BFS) and to the entry function.
- Guards: modifier name match (`nonReentrant`, `noReentrancy`, `lock`, `mutex`, `whenNotEntered`, case-insensitive) **plus** a body check of the
  modifier (a storage flag read in a `require`/`if-revert` before `_` and written on both sides of `_`), so custom locks are recognised.
- Read-only reentrancy: only the Semgrep-style known patterns (Curve, Balancer) as `REEN_V10_KNOWN_RO`, as anchors.

## 5. Unit tests (must pass before measuring)

Positive: DemoBank `withdraw`; SWC-107 examples; NFTTrader `closeSwapIntent` (ERC721 safeTransferFrom before status/accounting finished);
Game `makeBid` (`_sendEther` to previous bidder before `bidAddress` is overwritten); amphora `withdraw` → `_withdraw` (entry propagation).
Negative: the same functions with the state write moved before the interaction; with `nonReentrant`; with `transfer` instead of `call`;
a function whose only post-call write is an event or timestamp.

## 6. Measurement plan

1. Dev (trainset folds 0–2): iterate.
2. Check sets, numbers only: trainset folds 3–4; U1 before/after (changed functions); SmartBugs-curated reentrancy; SolidiFI reentrancy
   (injected, exact lines); CGT hand labels; Salzano.
3. Sealed sets untouched.
4. Rules reaching precision ≥ 0.9 on the check sets → human blind audit (~30) before they become labels.

## 7. Results (2026-12-07, function level vs human rows; dev = trainset folds 0-2, hold = folds 3-4)

Root causes found in the v9 module (reentrancy_v2.py) and fixed behind RULES_V10=1:
1. 77% of the files behind Reentrancy positives (46/60) import files that are not on disk → solc parse-only AST without references,
   types or stateVariable flags → no state read/write and no typed call could be seen. Fix: ast_resolve_v10.py (name resolution on a copy).
2. Typed/hook calls to admin-set targets were dropped as trusted. Fix: only constant/immutable/this are trusted; admin targets kept (_ADM).
3. Unknown interfaces: a call counts only for state-changing verbs (or value); approve/permit never; well-known getters never.
4. Owner-only functions and the target class are encoded in the pattern id (…_OWN, @kind.target[.via]) so each bucket is measured.

| Rule set counted as detection | recall dev | recall hold | precision dev | precision hold |
|---|---|---|---|---|
| v9 (REEN_024) | 0.22 | 0.22 | 0.16 | 0.22 |
| v10 any finding (anchor set) | 0.67 | 0.41 | 0.10 | 0.06 |
| v10 R1/R2/R3, not owner-only | 0.33 | 0.28 | 0.13 | 0.11 |
| v10 R3 (hook) | 0.07 | 0.07 | 0.50 | 0.75 |
| v10 R1/R2/R3 via low-level call or hook, untrusted target, direct (not via callee) | ~4/45 | ~6/46 | 4/8 | 6/8 |

Per bucket (TP/FP dev, hold): typed call to local or admin-set targets 4/87, 4/77; typed call to user-set state / array element 8/19, 5/25;
low-level call or hook to untrusted target, direct: 4/4, 6/2.

Conclusion: classic reentrancy (ETH via .call / NFT-777 hooks to attacker-controlled targets) is rule-detectable with precision ~0.5-0.75
(small n; human blind audit needed before any label use). Modern protocol/token-call reentrancy has the same static shape as safe code
(≈1 true case per 20 matching functions): rules are ANCHORS for those; the model trained on human labels must discriminate.
Decision: label candidates = R1/R2/R3 with kind in {call, hook}, untrusted target, direct; everything else = anchor (recall 0.67 dev / 0.41 hold).

## Step 2 (2026-12-08, RESEARCH_tools REEN-R1/R2)
REEN_V10_MODORDER (lock modifier listed after a modifier that calls out) and REEN_V10_LATELOCK (hand-written lock set after the external
call): unit tests pass (takeFees-before-nonReentrant fires; correct order silent). On the data: MODORDER 0 TP / 3 FP (hold), LATELOCK never
fires → rare patterns, kept as tier-C anchors. Reentrancy totals with all v10 rules: recall 0.53 dev / 0.37 hold (any finding), precision
0.11 / 0.08; label-candidate subset unchanged (see §7).

## Step 3 (2026-12-08): learning from Slither on the same files (diff_tools.py)
Slither-only positives (5): CAROL `stake` (call to a CONSTANT token address that was the attack path), a balance-delta withdraw
(reentrancy-balance), events-only cases. v10-only (2): wrappers reaching the call through a callee (entry propagation).
Changes (RULES_V10): constant/immutable typed targets are no longer dropped but emitted with suffix _CONST (anchor); new REEN_V10_BALDELTA
(balance read before an external call, delta after; Slither reentrancy-balance, Orion 2023).
Result with project context: recall 0.64 → 0.71 dev, 0.41 → 0.48 hold (anchor set); precision 0.10 → 0.09 / 0.07 → 0.06.
_CONST TP/FP dev 3/66, hold 3/106 (anchor only); BALDELTA 1/19 dev, 1/5 hold.
Timestamp lesson (diff_tools.py Timestamp): 18 Slither-only positives are blockhash/block.number randomness (weak-prng). RAND_001 already
fires there, but class_map maps BadRandomness to Timestamp only with now/block.timestamp on the line (D24, SWC-116 strict). Counting
RAND_001 on blockhash/block.number lines as Timestamp (v10_pc2_randblock): recall 0.55 → 0.67 dev, 0.53 → 0.64 hold, precision
0.16 → 0.19 / 0.12 → 0.14 (both up). Needs the user's decision because it changes the D24 class definition.
