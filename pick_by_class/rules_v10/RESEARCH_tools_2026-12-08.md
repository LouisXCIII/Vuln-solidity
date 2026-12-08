# RESEARCH: tools, papers and checklists for AccessControl / TOD / DoS / Reentrancy (2026-12-08)

Scope: detection conditions we can turn into AST/text rules on a single `.sol` file, often without imports. The four classes are
AccessControl, TOD/front-running (including DeFi slippage, deadline and spot price), DoS (including gas and griefing), and Reentrancy
(including token hooks, cross-function, read-only and protocol callbacks).
Already known to the rule author, so this file does not repeat them: Slither, Semgrep (Decurity), Aderyn, Wake, 4naly3er, Securify2,
Messi-Q, Sailfish, AutoAR, GPTScan, Chaliasos ICSE'24, Zhang ICSE'23 and Durieux ICSE'20. No LLM method is proposed as a rule.
Numbers were read from the papers. AChecker, eTainter, Ethainter, Clairvoyance, Nyx, the frontrunning-resistance paper and OSPREY were
read as PDF text; SliSE, SmartReco, ReEP, CrossInspector, SmartState and FlashDeFier were read through arXiv HTML summaries. Anything not
confirmed from a primary source is marked **[unverified]**.

Existing v10 rules (RULES_*.md in this folder) are taken as the baseline. Section (b) of each class lists only conditions that are new,
or that are specific refinements (mainly exclusions) of an existing rule, with the existing rule id named.

---

## 1. AccessControl

### 1a. Tools and papers

| Tool / paper | Condition (source → sink, guard, exclusions) | Reported numbers / dataset | URL |
|---|---|---|---|
| **AChecker** (Ghaleb, Rubin, Pattabiraman, ICSE'23), bytecode | **AC check** = a branch condition whose backward data flow contains both CALLER (msg.sender) and SLOAD. **AC state variable** = the storage the condition compares the caller with, or the storage it indexes with the caller. A mapping indexed by msg.sender counts as AC only if (i) its values are Boolean (detected by a `0xff` mask), or (ii) the loaded value is not used by any later operation. So `require(balances[msg.sender] >= x)` is **not** an AC check. **Sources** = user inputs (calldata, caller). **Sinks**: VAAC (violated AC) = SSTORE to an AC state variable; MAAC (missing AC) = SELFDESTRUCT, the SELFDESTRUCT beneficiary, and the DELEGATECALL target. Taint is inter-procedural and goes through storage. **Intended-behaviour filter**: an unguarded write to AC data that sits under non-AC constraints (e.g. `require(msg.value >= 1000)` in a "buy ownership" function) is reported as *potentially intended*. They negate the constraints and query the SMT solver; constraints on storage that is set once (e.g. `initialized`) are **not** treated as intended, so a broken `initialize` is still reported. | CVE set (15 AC CVEs): recall **80 %** vs SPCon 60, Mythril 26, Maian 13, Slither 6, SmartCheck 6, Manticore/Securify2/Ethainter 0. SmartBugs-wild (47,518 contracts, sampled manual check): precision **88.3 %** (highest). Popular-contracts (3,000): 21 flagged, **90 %** precision. RQ2: 8/10 sampled "vulnerable" were TPs; both FPs came from AC enforced in an *external* contract. 10/10 "intended" were benign. | https://people.ece.ubc.ca/mjulia/publications/ACheckerICSE2023.pdf |
| **Ethainter** (Brent et al., PLDI'20), Datalog on decompiled bytecode | Composite information flow with sanitisation. Vulnerabilities: **tainted owner variable** (an unguarded write from user input to a variable that a guard later compares msg.sender with), **tainted delegatecall** (target from user input in a public or publicly reachable function), **accessible selfdestruct**, **tainted selfdestruct** (beneficiary tainted), **unchecked tainted staticcall**. **Guard = sender guard**: a predicate that compares msg.sender directly, or indexes storage with msg.sender. **Non-sanitising guard**: the guard condition is itself tainted, or it does not involve the sender. **Taint that has reached storage is NOT removed by sender guards**, so a once-tainted owner keeps tainting later. Composite chains: escalate through one function to become "registered", then through an admin function, then selfdestruct. | Precision **82.5 %** of valid warnings (manual check). Its precision on other benchmarks is low as reported by AChecker: Ethainter flags `kill()` behind `onlyOwner` in some compilations. | https://yanniss.github.io/ethainter-pldi20.pdf |
| **SPCon** (Liu et al., ISSTA'22, distinguished paper) | Mines role structures (which addresses call which functions) from **transaction history**, then runs conformance testing / symbolic checks against the mined policy. Not usable on our offline single files. | 6 CVEs no other tool found and 11 new bugs. CVE-set recall 60 % (from the AChecker table). | https://personal.ntu.edu.sg/yi_li/files/Liu2022FPB.pdf |
| **OSPREY** (Ruaro et al., USENIX Sec'25, "Approve Once, Regret Forever") | **ACT = Approved Controllable TransferFrom**. R1: the contract is an approved spender (on chain). R2: a (partly) attacker-controllable call can reach `token.transferFrom(from, to, amt)` with `from` = a victim (not the attacker) and `to` = the attacker. R3: any account can execute it without reverting (no AC). **Main FP source in the prior tool (PrettySmart): 92/100 flagged were FPs; 78 of the 92 had `from == attacker` (msg.sender), 5 were AC-guarded and 9 had other blocking checks.** | 32,582 candidates and **410 confirmed exploitable** across Ethereum. 22 historical ACT attacks (14 in scope), losses above $65 M. | https://sites.cs.ucsb.edu/~vigna/publications/2025_USENIXSecurity_Approvals.pdf |
| **TRACE** (Chen et al., arXiv 2510.19254, 2025) | AC detection on **non-compilable** repositories. An LLM locates sensitive functions and completes snippets, then a call graph and CFG are built from the AST. We use only the static part. | Found 14/15 CVEs. 40 AC vulnerabilities in 83 repos, precision **87.0 %**. Its LLM step is not usable for us. | https://arxiv.org/abs/2510.19254 |
| **Dedaub Watchdog griefing disclosure** | A function callable by anyone runs `transferFrom(victim, bridge/contract, …)` on behalf of approvers. The attacker gains nothing; funds move or are locked. | 18 contracts, 564 accounts, about $80 M exposed. | https://dedaub.com/blog/mass-disclosure-of-griefing-vulnerabilities/ |
| SAST "How far are we" (Li et al., FSE'24, arXiv 2404.18186) | Benchmark of 788 files / 10,394 function-level vulnerabilities. AC category has 1,651 vulnerabilities. | Average AC detection **30.3 %**. The anonymised commercial tool "CSA" reached 88.8 % on AC, but its overall precision was **3.35 %**. Slither overall recall 36.2 %, precision 1.23 %. | https://arxiv.org/html/2404.18186v3 |
| Commercial: SolidityScan, Olympix, CertiK Skynet, QuillShield, MetaScan, Hacken, OZ, Diligence, Phalcon | **No public per-detector conditions found.** QuillShield is now a set of LLM "skills". The MetaTrust open-source fork **falcon-metatrust** lists a "Centralized" detector with risk levels and an "Arbitrary send erc20" detector with reduced FPs; the code is in `falcon/detectors/`, and "about 40 original rules have not been released". | — | https://github.com/aquynh/falcon-metatrust |
| Checklists | Cyfrin/Solodit: SOL-Basics-AC-2/4/5/7, SOL-Basics-PU-2/4/5 (`initializer` applied, `_authorizeUpgrade` secured, initialised), SOL-Defi-AS-12 (callback verifies caller), SOL-Signature-1..5, SOL-CR-4/6/7. SCSVS v1.2 V2: 2.8 "initialization functions … cannot be executed twice", 2.9 "modifiers … should not contain external calls", 2.10 tx.origin. SCSVS 2.0 I5.6: swap/flash callbacks must check `msg.sender == expectedPool`. OWASP SCWE-016/017/018/019/105/106/139/147. OWASP SC Top 10 2026: SC01 Access Control, SC10 Proxy & Upgradeability (uninitialised proxies, unguarded upgrades). | — | https://github.com/Cyfrin/audit-checklist , https://github.com/ComposableSecurity/SCSVS , https://scs.owasp.org/SCWE/ |

### 1b. New / refined rule conditions (AST or text)

**AC-R1 `ACC_ACVAR_WRITE`: write to an AC state variable from an unguarded function (AChecker VAAC on source)**
- Trigger, step 1: build `ACVARS`, the set of state variables V that appear in a `require`, `if` or modifier condition together with
  `msg.sender`, in one of these forms: `msg.sender == V`, `V == msg.sender`, `V[msg.sender]` where V is `mapping(address => bool)`, or
  `V[msg.sender]` where V maps to a non-bool but the loaded value is only compared, never used in arithmetic or assignment (AChecker
  forward check). Role libraries count too: `hasRole(R, msg.sender)` makes the role storage V.
- Trigger, step 2: a public/external, non-constructor function F writes V (`V = …`, `V[k] = …`, `delete V…`, `V.push`) and F has **no**
  sender guard on the path to the write.
- Exclusions:
  - (i) self-enrolment, i.e. the key is `msg.sender`, the value is a constant, and V is not named like a privilege
    (`owner|admin|minter|operator|governor|guardian|manager|role|auth|whitelist`). Example: `registered[msg.sender] = true`.
  - (ii) the write is guarded by a payment or price condition (`require(msg.value >= …)`, or `transferFrom(msg.sender, …)` before the
    write). AChecker calls this *potentially intended*: demote to anchor, do not drop.
  - (iii) the write sits under `initializer`/`onlyInitializing`, or under `require(!initialized)` **and** the same function sets
    `initialized = true`. If the flag is checked but never set, this is still a finding (AChecker Fig. 7).
- Tier: **B (label candidate)**. Rationale: AChecker reports 88–90 % precision with this exact definition, but with symbolic filtering.
  Source-level matching loses the symbolic step, so expect lower precision. The intended-behaviour exclusion covers its main FP family.
- Positive:
  ```solidity
  address public owner;
  modifier onlyOwner { require(msg.sender == owner); _; }
  function setOwner(address o) public { owner = o; }        // owner ∈ ACVARS, unguarded write
  function withdraw() public onlyOwner { payable(owner).transfer(address(this).balance); }
  ```
- Negative:
  ```solidity
  function buyOwnership() public payable { require(msg.value >= price); payable(owner).transfer(msg.value); owner = msg.sender; } // intended → anchor only
  function register() public { registered[msg.sender] = true; }   // self-enrolment
  ```
- Note for ACC_SET: this replaces its narrow name list with a **data-defined** variable list.
- Sources: AChecker §III-B/C/D. Ethainter "tainted owner variable".

**AC-R2 guard recogniser fix: a balance-style mapping is not a guard (affects all ACC_* rules)**
- Treat `require(X[msg.sender] >= a)`, `X[msg.sender] -= a` and similar as **non-AC**. Treat `require(isX[msg.sender])` on a
  bool mapping, `msg.sender == V` and `hasRole(…, msg.sender)` as AC guards.
- Ethainter's non-sanitising guard is also **not** a guard:
  - the condition does not mention `msg.sender`, `_msgSender()` or `tx.origin`. Example: `modifier onlyOwner(address caller) { require(caller == owner); _; }` compares a parameter.
  - the compared storage is itself in the AC-R1 writable set (a "tainted guard"). Mark the guarded sensitive functions as **composite**.
- Tier: improves precision of the existing ACC_SD/ACC_OWN/ACC_MINT rules.
- Sources: AChecker Alg. 1. Ethainter §4 (NonSanitizingGuard).

**AC-R3 `ACC_COMPOSITE`: a sensitive sink behind a guard whose variable is unguarded-writable (Ethainter)**
- Trigger: F has selfdestruct, delegatecall, mint, an ETH/ERC20 transfer of contract funds, or `upgradeTo`, and is guarded by a check on
  V, while AC-R1 fires on V.
- Report both functions: the writer as the label, the sink as an anchor.
- Tier: **A/B**. The chain is explicit in source, and Ethainter's composite category is the high-yield one.
- Positive:
  ```solidity
  function addAdmin(address a) external { admins[a] = true; }      // unguarded
  function kill() external { require(admins[msg.sender]); selfdestruct(payable(msg.sender)); }
  ```
- Negative: `addAdmin` has `onlyOwner`, and `owner` is written only in the constructor.

**AC-R4 `ACC_ACT`: approved-controllable transferFrom (OSPREY). Refines ACC_V10_FROM (dev precision 1/7)**
- Trigger: in a public/external function with no sender guard, `IERC20(t).transferFrom(from, to, amt)`,
  `safeTransferFrom(IERC20(t), from, to, amt)` or `t.call(abi.encodeWithSelector(0x23b872dd, from, …))`, where `from` comes from a
  **parameter or decoded calldata**, or from storage writable by AC-R1.
- Also fire when **both** `target` and `data` of a low-level `target.call(data)` come from parameters (a generic arbitrary call, which
  can encode transferFrom). Many 2023–2024 incidents (Socket, Unibot, Maestro) are this pattern.
- Exclusions (taken from OSPREY's manual FP analysis):
  - (i) `from` is `msg.sender` or `_msgSender()`, directly or through a local. This was 78 of 92 FPs in PrettySmart.
  - (ii) `require(from == msg.sender)`, or an allowance/approval check on `(from, msg.sender)` such as `_spendAllowance(from, msg.sender, …)`,
    `isApprovedForAll(from, msg.sender)` or `allowance[from][msg.sender] >= amt`.
  - (iii) `from` is bound by a verified signature or permit that is checked in the same function (`ECDSA.recover(...) == from`, or `permit(from, …)` just before).
  - (iv) `from == address(this)`.
  - (v) the token `t` is a constant/immutable **and** the contract never receives approvals (hard to know; keep as anchor).
- Tier: **B**. OSPREY confirmed 410 exploitable contracts with essentially this condition plus on-chain checks. Exclusions (i) and (ii)
  remove most of the false positives that PrettySmart (the comparison tool) produced.
- Positive:
  ```solidity
  function swapFor(address token, address from, uint amt) external { IERC20(token).transferFrom(from, address(this), amt); _swap(amt, msg.sender); }
  function exec(address target, bytes calldata data) external { (bool ok,) = target.call(data); require(ok); }
  ```
- Negative:
  ```solidity
  function deposit(uint amt) external { token.transferFrom(msg.sender, address(this), amt); }
  ```

**AC-R5 `ACC_CB_AUTH`: unauthenticated protocol callback (tightens ACC_V10_CALLBACK, dev 1/9)**
- Trigger: the function name is in a closed list and the body transfers assets or writes state using its parameters or `data`:
  - `uniswapV3SwapCallback`, `pancakeV3SwapCallback`, `algebraSwapCallback`: require `msg.sender == pool` (or a pool computed from the
    factory and the tokens).
  - `uniswapV2Call`, `pancakeCall`: require `msg.sender == pair`.
  - `onFlashLoan` (EIP-3156): require **both** `msg.sender == lender` **and** `initiator == address(this)`.
  - `executeOperation` (Aave): require **both** `msg.sender == POOL` **and** `initiator == address(this)`.
  - `receiveFlashLoan` (Balancer): require `msg.sender == vault`.
  - `onERC721Received` / `onERC1155Received`: only when they move assets or credit balances.
- Fire if the required check is missing, or if only one of the two required checks exists.
- Tier: **B**. The closed name list plus a missing *specific* check is far narrower than "any callback without a guard".
- Positive:
  ```solidity
  function onFlashLoan(address initiator, address t, uint a, uint f, bytes calldata d) external returns (bytes32) {
      require(msg.sender == lender);        // initiator not checked → anyone can make lender call us with crafted d
      (address victim) = abi.decode(d, (address)); IERC20(t).transferFrom(victim, address(this), a); ...
  }
  ```
- Negative: the same function also has `require(initiator == address(this))`.
- Sources: SCSVS 2.0 I5.6. Cyfrin SOL-Defi-AS-12. EIP-3156 security considerations **[unverified exact wording]**.

**AC-R6 `ACC_UUPS_EMPTY` / `ACC_INIT_OPEN`: refinements of ACC_UPG / ACC_INITLIB**
- `_authorizeUpgrade(address) internal override` with an **empty body and no modifier**: tier A, text-level.
- A function named `initialize|init|setup|__*_init` that is public/external, writes state, and has none of
  `initializer|reinitializer|onlyInitializing` and no `require(!initialized)`-style flag that the same function sets: tier B.
- An upgradeable contract (it inherits `Initializable`/`UUPSUpgradeable`) whose constructor lacks `_disableInitializers()`: anchor.
  The implementation can be initialised by anyone; this matters only for UUPS with selfdestruct or delegatecall in the implementation.
- Sources: Cyfrin SOL-Basics-PU-2/4/5. SCSVS 2.8. OWASP SC10:2026.

**AC-R7 `ACC_SIG`: signature-based authorisation without binding**
- Trigger: `ecrecover(...)` or `ECDSA.recover(...)` used to authorise a state change or transfer, where any of the following holds:
  - (a) the result is compared to a storage signer that can be zero, with no `!= address(0)` check on the result (raw `ecrecover` only);
  - (b) the hashed message has no nonce/used-hash mapping that is written in the same function;
  - (c) it has no `block.chainid` or EIP-712 domain separator;
  - (d) it has no deadline or expiry check.
- Report each sub-condition separately. (a) and (b) are AC (auth bypass/replay). (c) and (d) are lower tier.
- Exclusions: the OZ `EIP712` base with `_hashTypedDataV4` covers (c). A nonce mapping incremented in the function covers (b).
- Tier: (a) **A**, (b) **B**, (c) and (d) anchors.
- Sources: Cyfrin SOL-Signature-1..5. SCWE-019/105/147.

### 1c. Not statically detectable (single file)
- Whether an unguarded owner write is *intended*. AChecker needs an SMT solver even with full bytecode. Without one we can only demote.
- AC enforced in an **external** contract, e.g. a registry or authority called through an interface. This was AChecker's own remaining FP class.
- Whether a contract actually holds approvals (OSPREY R1), and whether a role holder is a multisig or timelock (SCWE-129/155, SC01:2026 governance).
- Role *policy* violations (who should be allowed); SPCon needs transaction history for this.
- Missing imports: inherited modifiers whose bodies we cannot see. Keep the trusted-name list (`onlyOwner`, `onlyRole`, `auth`, `requiresAuth`, …).

---

## 2. TOD / front-running (incl. DeFi slippage, deadline, spot price)

### 2a. Tools and papers

| Tool / paper | Condition | Numbers / dataset | URL |
|---|---|---|---|
| **Nyx** (Zhang et al., S&P'24) | **Definition**: a pair ⟨f1, f2⟩ is vulnerable if attacker a1 running f1 before victim a2's f2 strictly increases a1's assets **and** strictly decreases a2's assets, compared with the reverse order. Benign races (e.g. `donate` vs `withdraw`, where the victim cannot lose) are excluded. **Static pruning, necessary condition**: f1 must *influence the profit* in f2 **and** f2 must influence the profit in f1, through inter-transaction data dependence on storage. **Profiting nodes** = asset transfers (ERC20 `transfer`/`transferFrom`, a `Transfer` event, ETH sends) and **the entry of a payable function**. The analysis is cross-contract (xSDG). The pruning step removed 88.73 % of function pairs. **FN causes**: profit sent to an address variable instead of msg.sender, and assembly or low-level calls. | 513 real attacks in 235 contracts. Recall **90.19 %**, precision **70.89 %**: 32.6–90.2 pts more recall and 2.9–70.9 pts more precision than six earlier tools. Earlier tools: **54.92 %** of their alarms were benign data races. | https://liuluuuu.github.io/public_pdfs/Zhang%20et%20al.%20-%202024%20-%20Nyx%20Detecting%20Exploitable%20Front-Running%20Vulnerabilities%20in%20Smart%20Contracts.pdf , https://github.com/Troublor/Nyx |
| **Front-running benchmark** (Zhang et al., TSE'23) | Three attack patterns: **path-condition alteration** (the attacker changes data used in a condition of the victim's path), **computation alteration** (e.g. swap reserves), and **gas-estimation griefing**. Tools fail because of: no inter-contract analysis (222/383 sampled attacks were cross-contract), no hash/signature solving, weak patterns (Oyente compares ETH amounts across paths; Securify misses intermediate variables), and **no token support** (ERC20/721/777/1155 profits are ignored). | 513 attacks / 235 contracts. Best recall **6.04 %** (Securify); Mythril 3.12, Ethracer 2.53, Sailfish 1.56, Oyente, Conkas and Securify2 0. | https://arxiv.org/abs/2212.12110 |
| **Frontrunning resistance** (Holler et al., arXiv 2609.11535, Sep 2026) | Studied 287 professional audits with **393 frontrunning findings**. **55.2 %** fall outside MEV-style (monetary, consecutive) definitions: they are *eventual* attacks (not back-to-back) or *non-monetary* ones (griefing, blocking). On the 24 cases with fixes, **Nyx detected 2** and failed to run on 21 % of contracts; Sailfish failed on 67 % and detected 2. They propose a formal "deckstacking resistance" definition and synthesise *interaction conditions* for honest users (e.g. a user must bind slippage bounds). Resistant patterns: caller binding, user-bound commit–reveal, user-specified slippage, order-independent logic. | Found 2 new vulnerabilities. No precision or recall reported for a static checker. | https://arxiv.org/abs/2609.11535 |
| **DeFiTainter** (Kong et al., ISSTA'23) | Inter-contract taint analysis on bytecode. It rebuilds the call graph from constants, storage and parameters. **Source** = `balanceOf` (0x70a08231) of a manipulable pool/token. **Sinks** = `transfer` / `transferFrom` amounts (0xa9059cbb, 0x23b872dd). Price-calculation semantics are induced at a high level. | Precision **96 %**, recall **91.3 %**, 3 zero-days. | https://doi.org/10.1145/3597926.3598124 (abstract via https://aminer.org/pub/64b4bafb3fda6d7f0651ec7a) |
| **FlashDeFier** (arXiv 2411.01230, extends DeFiTainter) | Extra **sources**: `balanceOf`, `totalSupply`, `getReserves` (0x0902f1ac), `allowance`, `approve`, pair `swap`. Extra **sinks**: `transfer`, `transferFrom`, `withdraw(uint)`, `buy`, `sell`. | On 17 flash-loan price-manipulation incidents, DeFiTainter found **10/17** and FlashDeFier **13/17**. | https://arxiv.org/html/2411.01230v2 |
| **TODLER** (WETSEB'23) | TOD analyser. **[unverified]**: we could not read the paper's conditions or numbers. | — | https://lup.lub.lu.se/record/55fcc32f-70f4-4fb1-a044-f28e7a57f015 |
| **Veridise Vanguard** | "Frontrunning" detector: decides which functions are susceptible "based on the storage variable accesses". Its docs page says limitations and examples are TODO. The open-source Vanguard repo lists a Flashloan detector and `msg.value` in loop. **Names only.** | — | https://docs.veridise.com/vanguard/detectors , https://github.com/momo-ai/Vanguard |
| MetaTrust **falcon** | "Transaction Order Dependency" detector with several risk levels, and DeFi price manipulation found by taint analysis. Conditions are only in code (`falcon/detectors/`), not documented. | — | https://github.com/aquynh/falcon-metatrust |
| Checklists | Cyfrin: SOL-AM-FrA-1 (get-or-create), FrA-2 (two-transaction actions), FrA-3 (dust pre-emption causing reverts), FrA-4 (user-bound commit–reveal), SOL-AM-SandwichAttack-1, SOL-AM-PMA-1/2 (balance-ratio price, DEX spot price), SOL-Defi-AS-1/2/7/11/13/14 (hard-coded slippage, deadline, minAmountOut computed before the swap, **slippage computed on-chain**, slippage enforced at the last step), SOL-Integrations-Uniswap-9 (`slot0`), SOL-HMT-1 (Merkle front-run), SOL-Defi-Oracle-13. **SCSVS 2.0 I5 DEX/AMM**: I5.1 (min-out **and** absolute deadline passed through to the router), I5.2 (no `getReserves`/`slot0`/`getRate` as oracle), I5.8 (no on-chain Quoter), I5.9 (pre/post balance delta for fee-on-transfer tokens), I5.11 (protocol-enforced floor for aggregators), I5.15 (short deadlines on L2). SCWE-037/052/090/142/151. | — | https://github.com/Cyfrin/audit-checklist , https://github.com/ComposableSecurity/SCSVS/blob/master/2.0/0x300-Integrations/0x305-I5-DEX-AMM.md |

### 2b. New / refined rule conditions

**TOD-R1 `TOD_PROFIT_PAIR`: Nyx necessary condition at source level (implements the "TOD-01 writer→reader pairs" in RULES_TOD Next)**
- Trigger, for public/external functions f1 and f2 (f1 may equal f2):
  - f1 writes storage var V;
  - f2 reads V **on the data or control path of a profiting node P2**;
  - f2 writes storage W that reaches a profiting node P1 in f1 (the symmetric condition).
- Profiting nodes: an ETH send, an ERC20/721/1155 `transfer`/`transferFrom`/`safeTransferFrom`/`_mint` whose **recipient is
  `msg.sender`** or a parameter, or the entry of a `payable` function.
- Exclusions (Nyx pruning plus Definition 1):
  - (i) V is a mapping read and written only with key `msg.sender` (per-user state, e.g. `withdraw`/`withdraw`);
  - (ii) f1 only increases a quantity that f2 pays out, so the victim cannot lose (`donate` → `withdraw`);
  - (iii) f2 or f1 is owner-only (the attacker cannot call it);
  - (iv) the profit recipient is a fixed storage address (owner, treasury), so the attacker gains nothing.
- Tier: **B** for the self-pair (f1 = f2) with condition-on-caller-input (TOD-R2). **Anchor** for general pairs: Nyx still needs SMT to
  reach 71 % precision.
- Positive:
  ```solidity
  uint public reward; bytes32 public h;
  function solve(string calldata s) external { require(keccak256(bytes(s)) == h); payable(msg.sender).transfer(reward); reward = 0; }
  ```
- Negative:
  ```solidity
  function withdraw() external { uint a = bal[msg.sender]; bal[msg.sender] = 0; payable(msg.sender).transfer(a); }
  ```

**TOD-R2 `TOD_UNBOUND_CLAIM`: caller-unbound secret, proof or signature (path-condition alteration)**
- Trigger: a function pays an asset to `msg.sender` (or to a recipient that is not part of the checked data), and its success condition
  verifies caller-supplied data that does **not** include `msg.sender`/recipient. Forms:
  - (a) `keccak256(param) == storedHash` (puzzle/answer);
  - (b) `MerkleProof.verify(proof, root, leaf)` where `leaf` is built without `msg.sender` or the recipient;
  - (c) a signature recover over a message that excludes the recipient, with the payout going to `msg.sender`.
- Exclusions:
  - the hash or leaf includes `msg.sender` (user-bound commit–reveal: `keccak256(abi.encodePacked(msg.sender, secret, salt))`);
  - the payout goes to an address inside the verified leaf or message;
  - a commit phase exists, i.e. `commits[msg.sender]` is written earlier and checked here.
- Tier: **A/B**. This is the exact "resistant vs vulnerable" split of the 2026 resistance paper (caller binding) and Nyx Fig. 3a, and it
  is fully visible in source.
- Sources: Nyx §4.1 example. Frontrunning-resistance paper §2. Cyfrin SOL-AM-FrA-4, SOL-HMT-1.

**TOD-R3 `TOD_SALT_UNBOUND`: get-or-create / deterministic deploy front-run**
- Trigger: `create2`, `new C{salt: s}(…)` or `Clones.cloneDeterministic(impl, s)` in a public function where `s` is a parameter or
  derived without `msg.sender`. The function then assumes ownership of, or initialises, the result. Also fires when it does
  `if (pairs[a][b] == address(0)) createPair(a, b)` followed by pricing from that pair in the same function (get-or-create).
- Exclusions: the salt includes `msg.sender`; the function is owner-only.
- Tier: **B**.
- Sources: Cyfrin SOL-AM-FrA-1, FrA-2.

**TOD-R4 `TOD_SLIP_ONCHAIN`: ineffective slippage bound (covers the "min parameter present but ineffective (6)" misses)**
- Trigger: the `amountOutMin`/`minReturn`/`sqrtPriceLimitX96`/`min_dy` passed to a router or pool call is computed **in the same
  transaction** from a manipulable on-chain quote: `router.getAmountsOut(...)`, `quoter.quoteExactInput*`, `pool.slot0()`,
  `getReserves()`, `get_dy`, or `balanceOf(pair)`. Example: `min = getAmountsOut(x)[1] * 99 / 100`.
- Also fires when `sqrtPriceLimitX96` is `0` together with `amountOutMinimum = 0`.
- Exclusions: the bound comes from a function parameter (user-supplied), or from a Chainlink/TWAP value (`latestRoundData`, `observe`,
  `consult`) used with a tolerance.
- Tier: **B**. It is a textual data-flow chain, and auditors report it as a distinct finding class (Cyfrin SOL-Defi-AS-13 "slippage
  calculated on-chain", SCSVS I5.8 "Quoter not on-chain price").
- Positive:
  ```solidity
  uint[] memory q = router.getAmountsOut(amt, path); router.swapExactTokensForTokens(amt, q[1] * 95 / 100, path, address(this), block.timestamp);
  ```
- Negative:
  ```solidity
  function zap(uint amt, uint minOut, uint deadline) external { router.swapExactTokensForTokens(amt, minOut, path, msg.sender, deadline); }
  ```

**TOD-R5 `TOD_SLIP_NOT_PROPAGATED`: the user passes min/deadline, but they do not reach the swap**
- Trigger: the external function has a parameter named `min*|minOut|minAmount*|deadline|slippage`, and the inner router/pool call
  gets a literal (`0`, `block.timestamp`, `type(uint).max`) instead of that parameter. Also fires when the parameter is only checked
  **before** fees or extra transfers reduce the amount (the check is not at the last step).
- Exclusions: an explicit post-check `require(received >= minOut)` that uses a balance delta after the last transfer.
- Tier: **A/B**.
- Sources: SCSVS I5.1, I5.9. Cyfrin SOL-Defi-AS-14, SOL-Integrations-Uniswap-8.

**TOD-R6 `TOD_SPOT_SINK`: spot price into a value sink (DeFiTainter/FlashDeFier source and sink lists, refining TOD_DEFI_SPOT)**
- Sources:
  - `getReserves()`, `slot0()`;
  - `IERC20(x).balanceOf(pair|pool|address(this))` when x is a pool token;
  - LP `totalSupply()`;
  - Curve `get_virtual_price()`, `get_dy`; Balancer `getRate()`/`getPoolTokens`;
  - vault `pricePerShare()`/`convertToAssets()`.
- Sinks (the value flows into the amount of): `mint`, `borrow`, `transfer`/`transferFrom`, `withdraw(uint)`, liquidation size, or a
  collateral-value comparison.
- Sanitisers: Chainlink `latestRoundData`, Uniswap `observe`/`consult` (TWAP), or a check of the deviation between spot and TWAP.
- Tier: **B** if the source is `getReserves`/`slot0`/`balanceOf(pair)` and it reaches a `mint`/`borrow`/`transfer` sink.
  **Anchor** for `totalSupply`-only or vault-share sources.
- Rationale: DeFiTainter reports 96 % precision with source = `balanceOf` and sinks = transfers. FlashDeFier's wider list adds recall.

**TOD-R7 `TOD_4626_INFLATION` (narrows 4626/4626ENTRY, dev precision 0/18)**
- Fire only if **all** hold:
  - (a) `totalAssets()` returns `asset.balanceOf(address(this))` (so a donation changes it);
  - (b) the share formula has the form `supply == 0 ? assets : assets * supply / totalAssets()`;
  - (c) there is no `_decimalsOffset()` override returning >0, no `+ 1` / `+ 10**offset` virtual term, and no dead-share mint
    (`_mint(address(0)|DEAD, MIN)`) in the first deposit;
  - (d) there is no minimum-shares check (`require(shares > 0)` alone is **not** enough).
- Tier: **B**. Otherwise drop the rule, as RULES_TOD Next already proposes.
- Sources: Cyfrin SOL-Defi-General-4 (initial deposit). OZ ERC4626 virtual offset **[unverified link]**.

**TOD-R8 `TOD_PERMIT_GRIEF` (non-monetary front-run, cross-listed as DoS)**
- Trigger: `IERC20Permit(t).permit(owner, spender, v, r, s, …)` called **outside** `try/catch`, followed by `transferFrom(owner, …)`
  in the same function. An observer can submit the permit first; the nonce is consumed and the victim's transaction reverts.
- Exclusions: wrapped in `try … catch {}`, or the code checks `allowance >= amount` before calling permit.
- Tier: **A**. Pure syntax; this is the "non-monetary" frontrunning category the 2026 paper found in about 22 % of audit findings.
- Sources: Cyfrin SOL-AM-FrA-3 (pre-empting causes reverts). OZ `IERC20Permit` security note **[unverified exact wording]**.

### 2c. Not statically detectable
- Profitability (Nyx Definition 1 needs symbolic profit comparison), and *eventual* (non-consecutive) attacks, which are 18.6 % of audit findings.
- Whether a user-supplied `minOut` is *meaningful* (front-end responsibility). The 2026 paper treats this as a user interaction condition, not a contract property.
- Cross-contract computation alteration when the pool or router code is not in the file: 222/383 attacks in the benchmark were inter-contract.
- Oracle quality (TWAP window, heartbeat, sequencer uptime): these are config values, so only anchors are possible (Cyfrin SOL-Defi-Oracle-3/4/5/7).

---

## 3. DoS (incl. gas and griefing)

### 3a. Tools and papers

| Tool / paper | Condition | Numbers / dataset | URL |
|---|---|---|---|
| **eTainter** (Ghaleb et al., ISSTA'22), bytecode taint | **Sources**: CALLDATALOAD/COPY, CALLER, ORIGIN, CALLVALUE, and SLOAD of **storage that users can write** (checked separately). **Unbounded loop**: sink = the JUMPI condition of a loop exit; vulnerable if user-written storage (e.g. an array grown by `push` in a public function) reaches it. **DoS with failed call**: sink = the CALL target address, **only if the CALL is in a loop body and its return value is the condition of a revert**. **Protective patterns that suppress a report**: (1) the path is owner/authorised-only (modifier or `require(msg.sender == owner)`); (2) **resumable loops**, i.e. a `gasleft()` check in the loop header or body with a saved index. **Filters**: compiler-generated loops over bytes/strings; loops over fixed-size arrays. **Residual FP**: the `uint i = arr.length++` idiom, which forms a bytecode loop. Clearing an array (`arr = new T[](0)`, `delete arr`) iterates over all elements (GovernMental). | Annotated set (28 contracts): precision **90.4 %**, recall **94 %**, F1 92.2 vs MadMax 64.9 / 74 / 69.2. Unbounded loops P 87.5 / R 94.6 (MadMax 60.5 / 70.2). DoS with failed call P **100** / R 92.3. Prevalence: about 5 % of 60,612 Ethereum contracts and about 2.5 % of 3,000 popular contracts. | https://people.ece.ubc.ca/mjulia/publications/eTainter_2022.pdf |
| **MadMax** (Grech et al., OOPSLA'18) | Three classes: **unbounded mass operation** (a loop over a storage array that grows), **wallet griefing** (sends to many addresses in a loop; one failure reverts everything), **loop induction-variable overflow** (the type of the loop variable, e.g. `uint8`, is narrower than the bound). eTainter showed its FP sources: it treats any loop bounded by a storage array size as unbounded, even when the array is static or owner-only. | Flagged 4.1 % (unbounded), 0.12 % (griefing) and 1.2 % (induction overflow) of contracts. Precision 64.9 % as re-measured by eTainter. | https://blog.acolyer.org/2018/12/10/madmax-surviving-out-of-gas-conditions-in-ethereum-smart-contracts/ |
| **SmartState** (Liu et al., ISSTA'24, arXiv 2406.15988) | **State-reverting vulnerabilities**: (a) profit-gain (revert until the outcome is favourable) and (b) **DoS** (force a revert in a loop or critical function). Uses an *assertion-related state dependency* (one function writes state that a `require`/`assert`/`revert` in another function reads) plus a temporal order mined from transaction history. | Precision **87.23 %**, recall **89.13 %**. 406 new SRVs in 47,351 contracts. | https://arxiv.org/html/2406.15988v1 |
| **CrossInspector** (arXiv 2408.15292) | DoS rule = `isInLoop(ExternalCall)` (cross-contract aware). | On 334 contracts (all four types): P 97 %, R 96.75 %, vs Slither 80.8 / 50.5. | https://arxiv.org/html/2408.15292v1 |
| **SmartScan** (arXiv 2105.02852) | DoS caused by an **unexpected revert** (static scan, then dynamic confirmation). | **[unverified numbers]** | https://arxiv.org/pdf/2105.02852 |
| Gasper / GasChecker | Gas-*cost* optimisation (expensive patterns), **not** DoS. Not relevant to the DoS label. | — | — |
| Vanguard, falcon | Vanguard: `msg.value` in loop, `delegatecall` in loop. falcon: "Transfer Inside a Loop". Names only. | — | (as above) |
| SAST "how far" | DoS category, 1,389 vulnerabilities: average detection **16.2 %**; best was Securify2 at 64 %. | | https://arxiv.org/html/2404.18186v3 |
| Checklists | Cyfrin: SOL-AM-DOSA-1..5 (withdrawal pattern, **minimum transaction amount**, blacklistable tokens, **queue processing**, low-decimal tokens), SOL-AM-GA-2 (**precise gas-limit manipulation**), SOL-EC-6/7/8/9 (fixed gas amount, call consuming all gas, **large return data**), SOL-Heuristics-5 (**try/catch and gas shortage**), SOL-Basics-AL-9..12, SOL-Basics-Payment-1/6. SCSVS v1.2 V9: 9.2 (flow must not block if a participant is absent), 9.4 (every require/assert has a passing variant), **9.6 (external calls must not be arguments of require/assert)**. SCWE-032/058/059/073/077/109/126/136/148. ToB token checklist: pausable tokens and owner blacklists can trap contracts. OWASP SC10:2025 DoS. DoS is not in the 2026 Top 10. | | https://github.com/Cyfrin/audit-checklist , https://github.com/ComposableSecurity/SCSVS/blob/master/1.2/0x18-V9-Denial-Of-Service.md , https://secure-contracts.com/development-guidelines/token_integration.html |

### 3b. New / refined rule conditions

**DOS-R1 `DOS_LOOPVAR_NARROW`: loop induction variable narrower than the bound (MadMax class 3)**
- Trigger: `for (uintN i …; i < X.length …)` or `while (i < X.length)` with N < 256 (`uint8`/`uint16`/`uint32`, or `var i = 0` in
  Solidity <0.5, which infers `uint8`), where X is a dynamic storage array growable by a non-owner public function.
- Effect: in versions before 0.8 the counter wraps and the loop never ends (OOG). From 0.8 on it reverts at 2^N, so the function is DoS'd
  once the array is longer.
- Exclusions: X is fixed-size, or X grows only in owner-only functions.
- Tier: **A**. Pure syntax with an exact semantic consequence.
- Positive:
  ```solidity
  address[] public players; function join() external payable { players.push(msg.sender); }
  function payout() external { for (uint8 i = 0; i < players.length; i++) { payable(players[i]).transfer(1 ether); } }
  ```
- Negative: `for (uint256 i; i < players.length; ++i)`, or `players` is filled only in the constructor.

**DOS-R2 `DOS_CLEAR_UNBOUNDED`: clearing a user-growable dynamic array (eTainter GovernMental pattern)**
- Trigger: `delete arr`, `arr = new T[](0)` or `arr.length = 0` (pre-0.6), where `arr` is a storage dynamic array of a type whose
  elements are deleted one by one (non-zero elements or structs), and `arr` is pushed by a non-owner public function.
- Exclusions: owner-only function; or the array is bounded by a `require(arr.length < MAX)` in the pushing function.
- Tier: **B**.

**DOS-R3 exclusions for D1/D2 (eTainter protective patterns plus filters, to raise precision)**
- Do not fire when:
  - (a) the loop header or body contains `gasleft()` (resumable loop) and a storage index is saved, e.g. `lastProcessed = i`;
  - (b) the function is owner/role-only (eTainter excludes these; RULES_DoS uses "privileged" only for PUSH_ADMIN);
  - (c) the bound is a fixed-size array, or a storage array written only in the constructor or owner functions;
  - (d) the pushing function has a `require(arr.length < MAX)` cap;
  - (e) the pushing function enforces a minimum amount (`require(amount >= MIN_*)`). Cyfrin SOL-AM-DOSA-2 says a dust minimum is the standard mitigation, so demote rather than drop.
- Rationale: these are the exact exclusions that took eTainter from MadMax's 64.9 % precision to 90.4 %.

**DOS-R4 `DOS_INSUFFICIENT_GAS_GRIEF`: 63/64-rule griefing in relayer, executor or keeper code**
- Trigger: a public function marks a request as consumed (writes `executed[id] = true`, `nonces[x]++`, `queue.pop`, or `delete req`) and
  then makes an inner call `target.call{gas: g}(data)` or `try target.f{gas: g}(…)`. The call's failure is tolerated: the success flag
  is not `require`d, or the catch is non-reverting. And there is **no** check of the form `gasleft() >= g * 64 / 63 + C`, or
  `require(gasleft() > g)` placed after the call.
- Exclusions: the inner call's failure reverts the whole transaction; or the call has no explicit gas and the function is not a relayer
  (no `executed`/nonce write).
- Tier: **B**.
- Sources: SCWE-059 "Insufficient Gas Griefing". Cyfrin SOL-AM-GA-2, SOL-EC-6/7, SOL-Heuristics-5.
- Positive:
  ```solidity
  function execute(Req calldata r) external { require(!done[r.id]); done[r.id] = true; (bool ok,) = r.to.call{gas: r.gas}(r.data); emit Exec(r.id, ok); }
  ```
- Negative: the same function adds `require(gasleft() >= r.gas * 64 / 63 + 10_000)` before the call.

**DOS-R5 `DOS_RETURNBOMB`: copying return data from an untrusted callee in a must-succeed path**
- Trigger: `(bool ok, bytes memory ret) = target.call…(…)` where `target` comes from a user, parameter or storage set by users, inside a
  function that must complete for others (liquidation, settlement, relayer, queue processing). It fires even when the call is given a
  gas cap, because the copy cost is paid by the caller.
- Exclusions: assembly `call` with `retSize` 0, or `ExcessivelySafeCall`; the target is `msg.sender` (self-grief only).
- Tier: **anchor**. Whether solc copies the return data even for `(bool ok, )` depends on the compiler version **[unverified per version]**.
- Sources: Cyfrin SOL-EC-8/9.

**DOS-R6 `DOS_REQUIRE_EXTCALL` (SCSVS 9.6): an external call directly inside `require`/`assert` to a non-caller receiver**
- Trigger: `require(x.send(v))`, `require(token.transfer(to, a))` or `assert(x.call…)` where `to`/`x` ≠ msg.sender.
- This is a narrower, text-level subset of DOS_V10_PUSH_*, and its rationale comes from SCSVS 9.6. Use it to rank the PUSH anchors: a
  hit is more likely a real DoS than a generic push.
- Tier: **B** if inside a loop (eTainter: P 100 % for "DoS with failed call" defined exactly as a revert on the call's return in a loop).
  **Anchor** outside a loop.

**DOS-R7 `DOS_QUEUE_GROWTH`: unbounded withdrawal or request queue processed in order**
- Trigger: a public function appends to a storage queue (`queue.push`, or `requests[tail++] = …`) with no minimum amount, and a
  processing function iterates from `head` to `tail` (or `queue.length`) in one call, without a `maxItems`/`count` parameter.
- Exclusions: processing takes `(start, count)` or `n` (pagination); there is a minimum amount; the push is owner-only.
- Tier: **B**.
- Sources: SCWE-126. Cyfrin SOL-AM-DOSA-2/4.

**DOS-R8 `DOS_PERMIT_GRIEF`**: same as TOD-R8 (permit without try/catch). Report it under DoS as well, because the effect is a revert.

### 3c. Not statically detectable
- Whether a "growable" array reaches the gas limit in practice (growth rate, cost per iteration). Even eTainter treats this as a potential vulnerability.
- Logic-revert DoS, i.e. a bug that makes a call revert. This is 180/264 audit DoS rows in our labels. SmartState needs transaction-history temporal order; without it this is only a weak `require` cross-function dependency (anchor).
- Token behaviour (blacklist, pause, fee, low decimals) when the token address is a parameter or comes from an import (Cyfrin SOL-AM-DOSA-3/5).
- Participant-absence deadlocks (SCSVS 9.2) and economic disincentives (9.3).

---

## 4. Reentrancy (modern: hooks, cross-function, read-only, protocol callbacks)

### 4a. Tools and papers

| Tool / paper | Condition | Numbers / dataset | URL |
|---|---|---|---|
| **Clairvoyance** (Xue et al., ASE'20), Slither IR | **Taint sources** = public function parameters, `msg.sender`, `tx.origin`. A vulnerable path exists if (1) a **tainted contract object** has any public method called, or (2) a **tainted address** has a low-level call. Taint passes through address-to-contract binding (`C(addr)`). Cross-contract XCFG. **Five path-protective techniques (PPTs) filter the paths**: **PPT1** `isAuthorized(msg.sender) ∨ hasPermit(msg.sender)` checked **before the call in the same function**; **PPT2** a hard-coded target (`addr == const`, or `C(const)`); **PPT3** PPT1/PPT2 inside a self-defined modifier, including `onlyHuman`/extcodesize EOA checks; **PPT4** a lock: `isChecked(v) ≻ w(v) ≻ call ≻ w'(v)` with w ≠ w'; **PPT5** CEI: the integer state is checked and written before `transfer()`. | 11,714 Etherscan contracts. Precision **73.8 %** vs Slither 1.85, Oyente 14.28, Securify 0.49. PPTs explain **67.5 %** of Slither FPs, 71.4 % of Oyente's and 95.15 % of Securify's. 101 new bugs. | https://yuleisui.github.io/publications/ase20.pdf |
| **SliSE** (Cai et al., **FSE'24**, not ICSE) | Slicing criteria: `Backward_Slicing[User_Input_Address.call.value()]` and `Backward_Slicing[ERC(User_Input_Address).call_function()]` (ERC777/1155 hooks), on an inter-contract PDG. A vulnerable path is Check (`require`) → Interaction → Effect. Then symbolic reachability. It admits that recognising guards is the main FP source. | DB1 (1,322 audited DApp projects, 81 reentrancy bugs, average 1,812 LOC): F1 **78.65** (P 72.16) vs Slither 6.99, Sailfish 0, Mythril 9.26. DB2 (230,548 contracts): F1 69.09, R 92.68. DB3 (SmartBugs, 143 contracts): F1 80.0, R 96.77; Slither 46.9 there. | https://arxiv.org/abs/2403.11254 |
| **ReEP** ("Unity is Strength", arXiv 2402.09094) | Re-verifies other tools' reports. **FP causes: 55 % missing permission-control verification, 41 % no analysis of the external callee** (the callee changes no state and moves no assets). It builds a state-maximum-correlation CFG for pruning, then cross-contract symbolic execution. | It lifts the average precision of 8 tools from **0.5 % to 73 %** (Slither 0.7 → 77.5). Merging 6 tools gives 83.6 %. | https://arxiv.org/html/2402.09094v2 |
| **SmartReco** (ICSE'25) | **Read-only reentrancy (ROR)**: an *entry function* (public, state-changing, makes an external call while state is inconsistent) and a *victim function* (a view in another DApp that reads that state for pricing). It finds DApp boundaries, then statically locates entry and victim candidates, then confirms by multi-function fuzzing with on-chain data. | 45 labelled RORs: precision **88.63 %**, recall **86.36 %** (abstract; the HTML v2 says 88.64 / 86.67). 43 new RORs in 123 DApps. About $30 M lost to ROR in three years. | https://arxiv.org/abs/2409.18468 |
| **CrossInspector** | Reentrancy = `isContained(ExternalCall) ∧ isContained(call.value)`, cross-contract. | On 334 contracts: P 97 / R 96.75. Pluto 95.4 / 82.6, Slither 80.8 / 50.5. | https://arxiv.org/html/2408.15292v1 |
| **Pluto** / **SmartDagger** (ISSTA'22) / **ReDefender** | Pluto: inter-contract CFG plus symbolic execution, with no inter-contract data flow, so it has FPs. SmartDagger: recovers contract attributes from bytecode for cross-contract bugs; 11 new bugs in 250 contracts. ReDefender: fuzzing. **[unverified]**: no exact conditions read. | | https://conf.researchr.org/details/issta-2022/issta-2022-technical-papers/38 |
| **Reentrancy in the age of LLMs** (Ressi et al., arXiv 2603.26497, 2026) | Evaluated 11 static or symbolic tools on Solidity 0.8+. **FP/FN causes**: modifier recognition (`nonReentrant`, `onlyOwner`), cross-function cases, delegatecall, static-call classification (read-only), syntax newer than 0.8, inheritance. | 432-contract aggregate (122 reentrant): **Slither P 0.88 / R 0.95 / F1 0.92**, Oyente+ 0.83, Sailfish 0.58 (R 0.42), Mythril 0.61. On 143 modern minimal examples Slither F1 drops to 0.76. | https://arxiv.org/abs/2603.26497 |
| Checklists | Cyfrin: SOL-AM-ReentrancyAttack-1 (**a view returns a stale value during interactions**), -2; SOL-EC-1 (reenters a *different* function); SOL-EC-13 (CEI); **SOL-Heuristics-4 (`nonReentrant` placed before every other modifier)**; SOL-Token-FE-7 (ERC777); SOL-Token-NfE1-2/3 (ERC721/1155 safe transfers). SCSVS 2.0 I5.7 (Curve V2 / Balancer LP pricing read-only reentrancy: check the pool's lock or use safe helpers), I5.14 (V4 hooks are untrusted). SCSVS v1.2 4.5. SCWE-046/**137 (read-only via view staleness)**/**138 (ERC721/1155 safe-transfer callbacks)**. ToB token checklist: "not ERC777 / no external call in transfer". OWASP SC08:2026. | | (as above) |

### 4b. New / refined rule conditions

**REEN-R1 `REEN_MODIFIER_ORDER`: lock placed after a modifier that makes an external call (fits the popcorn `deposit` case in RULES_Reentrancy §3)**
- Trigger: function F has `nonReentrant` (or another lock modifier), and a modifier listed **before** it in F's modifier list contains an
  external call or calls an internal function that does one. Example: `takeFees` → `adapter.deposit`, or a `harvest`/`accrue`/`update`
  modifier. The lock is not yet set while that modifier's call runs.
- Exclusions: the earlier modifier only reads (view or staticcall), or calls a constant/immutable well-known target.
- Tier: **B**. It is syntactic, and Cyfrin lists it as a heuristic (SOL-Heuristics-4).
- Positive:
  ```solidity
  function deposit(uint a) external takeFees nonReentrant { ... }   // takeFees calls strategy.harvest()
  ```
- Negative: `function deposit(uint a) external nonReentrant takeFees { ... }`

**REEN-R2 `REEN_LOCK_BROKEN`: custom lock that does not lock (Clairvoyance PPT4, inverted)**
- Trigger: a manual lock variable L is checked (`require(!L)` or `require(L == 0)`), but on the path to the external call it is **not set
  before the call**. Variants: it is set only after the call; it is reset before the call; or it is set in one branch only.
- Also fires for a modifier lock whose `_` comes before the set.
- Tier: **A**. The lock exists, so the developer intended protection, and the ordering is visible in the AST.
- Positive:
  ```solidity
  bool locked; function withdraw() external { require(!locked); (bool ok,) = msg.sender.call{value: bal[msg.sender]}(""); locked = true; bal[msg.sender] = 0; locked = false; }
  ```

**REEN-R3 exclusions and tiering for REEN_V10_CEI / XFN (Clairvoyance PPTs plus ReEP)**
- Demote to anchor (do not drop, because RULES_Reentrancy rightly rejects "onlyOwner ⇒ safe") when:
  - **PPT1/3**: a msg.sender authorisation check or modifier is on F and on every external entry that reaches the call;
  - **PPT3**: an EOA-only guard (`msg.sender == tx.origin`, or `extcodesize(msg.sender) == 0` / `msg.sender.code.length == 0`).
- **Drop** when:
  - **PPT2**: the call target is a literal address or a `constant`/`immutable` set from a literal (already in the v10 negatives);
  - **ReEP 41 % class**: the callee type is defined **in the same file**, and the called function is `view`/`pure`, or its body has no
    external call, no ETH send and no token transfer (it cannot hand control back).
- Rationale: these classes account for 67.5 % (Clairvoyance) and 55 % + 41 % (ReEP) of FPs in published tools.

**REEN-R4 `REEN_USER_TARGET`: SliSE slicing condition as a precision filter**
- Require that the interaction target, or the token in a token call, is **derived from user input**: a parameter, `msg.sender`,
  calldata-decoded data, or a storage address written by a non-owner function.
- Calls to a storage address set only in the constructor or by owner functions become anchors (e.g. `strategy.deposit()` with an owner-set `strategy`).
- Tier: raises CEI/HOOK from anchor to **B** when the target is user-derived. SliSE gets R > 90 % with this criterion.

**REEN-R5 `REEN_HOOK_IMPLICIT`: token calls that run hooks without "safe" in the name (extends REEN_V10_HOOK)**
- OZ ERC1155 `_mint` / `_mintBatch` always call `onERC1155Received` on contract receivers.
- ERC721 `_safeMint` (and `safeMint` wrappers).
- ERC777 hooks fire on **both** sides: `tokensToSend` on the *sender's* registered hook during `transferFrom(from, …)`, before balances
  change. This makes `token.transferFrom(msg.sender, this, a)` at the **start** of a function a reentrancy point if the function
  computes something from `token.balanceOf(this)` *before* that call (Uniswap V1 / imBTC-style, Apr 2020) **[incident attribution unverified]**.
- Flash-loan **lender** side: `receiver.onFlashLoan(...)` or `IFlashBorrower(msg.sender).…` is an interaction. State such as reserves
  or a total written after it is stale during the callback.
- Exclusions: the token is a constant/immutable known hook-free token (WETH, USDC, USDT, DAI); `nonReentrant` is on every entry that writes the same state.
- Tier: **B**.

**REEN-R6 `REEN_RO_CONSUMER`: read-only reentrancy, consumer side (complements REEN_V10_RO, which is producer side)**
- Trigger: the contract reads a known reentrancy-sensitive view of an **external** pool or vault, and uses the result in a value sink
  (borrow limit, collateral value, mint, liquidation, share price). Known views:
  - Curve `get_virtual_price()`, `calc_withdraw_one_coin`, `lp_price`;
  - Balancer `getRate()`, or `getPoolTokens` + BPT `totalSupply`;
  - ERC4626 `convertToAssets`/`pricePerShare` of a vault that pays out ETH.
- Exclusions:
  - (Balancer) `VaultReentrancyLib.ensureNotInVaultContext(vault)` is called before the read;
  - (Curve) a lock-probe call is made first, e.g. `pool.claim_admin_fees()`, `withdraw_admin_fees()` or `remove_liquidity(0, …)`;
  - the value is only used for display (view, no sink).
- Tier: **B** for Curve/Balancer names with a sink. Otherwise anchor.
- Sources: SCSVS 2.0 I5.7. SCWE-137. Cyfrin SOL-AM-ReentrancyAttack-1. SmartReco victim/entry definitions.
  Incidents commonly cited are dForce (Feb 2023), Sentiment (Apr 2023) and Conic (Jul 2023) **[dates not re-verified here]**.
- Positive:
  ```solidity
  function borrowLimit(address u) public view returns (uint) { return lpBal[u] * ICurve(pool).get_virtual_price() / 1e18 * ltv / 1e4; }
  ```
- Negative: `borrow()` calls `ICurve(pool).claim_admin_fees()` (which reverts if the pool is locked) before using `get_virtual_price()`.

**REEN-R7 `REEN_RO_PRODUCER` (precision condition for REEN_V10_RO)**
- Fire only when:
  - the view V is `external`/`public` and computes from state S that is written **after** an ETH send or hook in another function F;
  - F is protected by `nonReentrant`. The lock does *not* cover views; this is the typical ROR shape.
  - V is part of a pricing interface: its name contains `price|rate|virtual|share|assets|reserve|totalValue`.
- Tier: **anchor**. Exploitability depends on a third-party consumer (SmartReco needs cross-DApp fuzzing).

### 4c. Not statically detectable
- Cross-contract reentrancy across separately deployed contracts that use **separate** locks, and protocol-level reentrancy through
  adapters or strategies when their code is not in the file (popcorn case; ReEP's 41 % class when the callee is imported).
- Whether a token is ERC777 or otherwise hook-bearing when its address is a parameter or comes from storage.
- Read-only reentrancy *exploitability*, which requires a consumer DApp (SmartReco is cross-DApp by definition).
- Path feasibility (SliSE, ReEP and Pluto all use symbolic execution for this step). Without it, keep CEI as an anchor, as RULES_Reentrancy already concludes.

---

## 5. Commercial / professional tools: what is actually public

| Tool | Public detector conditions? | What we found |
|---|---|---|
| SolidityScan (CredShields) | **Names only, not even a public list found.** Docs intro has no detector taxonomy. CredShields led OWASP SC Top 10 2026. | https://docs.solidityscan.com/ |
| Olympix | **No public list or conditions.** Marketing: "proprietary static analyzer". | https://partners.circle.com/partner/olympix |
| CertiK Skynet / SuperBlock, Hacken, BlockSec Phalcon, OZ Defender / Code Inspector, Consensys Diligence fuzzing, Sec3 X-ray | **No per-detector conditions found** in this search. Hacken-Fuzz is service-only. **[unverified: not exhaustively searched]** | https://hacken.io/discover/audit-tools-review/ |
| MetaTrust MetaScan | Engines are documented (static, GPTScan, prover). The open fork **falcon-metatrust** has detectors for TOD (risk levels), price manipulation (taint), transfer inside a loop, Centralized, Arbitrary send erc20, and lower-FP reentrancy. Conditions are in the code only. | https://github.com/aquynh/falcon-metatrust |
| QuillShield | Now an LLM "skills" pack (out of scope). | https://github.com/quillai-network/quillshield_skills |
| Veridise Vanguard | Reentrancy, Flashloan, Suicide, Uninitialized State, Msg Value Loop, Delegatecall Loop, Tainted Send, Frontrunning ("storage variable accesses"; docs TODO). | https://github.com/momo-ai/Vanguard |
| Anonymised commercial "CSA" in the FSE'24 SAST study | Recall 72 %, precision **3.35 %**. Commercial recall is bought with very low precision. | https://arxiv.org/html/2404.18186v3 |

---

## 6. Priority for implementation (by expected precision on our labels)

1. **Tier A, pure syntax**: AC-R6 empty `_authorizeUpgrade`, AC-R7(a), TOD-R8/DOS-R8 permit without try/catch, DOS-R1 narrow loop counter, REEN-R2 broken lock, REEN-R1 modifier order, TOD-R5 min/deadline not propagated.
2. **Tier B, data-defined**: AC-R1 + AC-R2 (data-defined AC variables, which replace the ACC_SET name list), AC-R4 ACT with OSPREY exclusions, AC-R5 callback with *specific* checks, TOD-R2 caller-unbound claim, TOD-R4 on-chain slippage, TOD-R6 spot source → value sink, DOS-R4 gas griefing, DOS-R7 queue, REEN-R5/R6.
3. **Precision filters for existing anchors**: DOS-R3 (eTainter protective patterns), REEN-R3 + REEN-R4 (PPTs, ReEP callee check, SliSE user-derived target), TOD-R7 (4626 narrowing).

## Sources
- AChecker, ICSE'23: https://people.ece.ubc.ca/mjulia/publications/ACheckerICSE2023.pdf
- Ethainter, PLDI'20: https://yanniss.github.io/ethainter-pldi20.pdf ; https://dedaub.com/blog/ethainter-a-smart-contract-security-analyzer-for-composite-vulnerabilities/
- SPCon, ISSTA'22: https://personal.ntu.edu.sg/yi_li/files/Liu2022FPB.pdf
- OSPREY / ACT, USENIX Security'25: https://sites.cs.ucsb.edu/~vigna/publications/2025_USENIXSecurity_Approvals.pdf
- TRACE, 2025: https://arxiv.org/abs/2510.19254
- Dedaub griefing disclosure: https://dedaub.com/blog/mass-disclosure-of-griefing-vulnerabilities/
- eTainter, ISSTA'22: https://people.ece.ubc.ca/mjulia/publications/eTainter_2022.pdf
- MadMax, OOPSLA'18 (summary): https://blog.acolyer.org/2018/12/10/madmax-surviving-out-of-gas-conditions-in-ethereum-smart-contracts/ ; https://github.com/nevillegrech/MadMax
- SmartState, ISSTA'24: https://arxiv.org/html/2406.15988v1
- SmartScan: https://arxiv.org/pdf/2105.02852
- CrossInspector: https://arxiv.org/html/2408.15292v1
- Nyx, S&P'24: https://liuluuuu.github.io/public_pdfs/Zhang%20et%20al.%20-%202024%20-%20Nyx%20Detecting%20Exploitable%20Front-Running%20Vulnerabilities%20in%20Smart%20Contracts.pdf ; https://github.com/Troublor/Nyx
- Front-running benchmark, TSE: https://arxiv.org/abs/2212.12110 ; https://ar5iv.labs.arxiv.org/html/2212.12110
- Frontrunning resistance, 2026: https://arxiv.org/abs/2609.11535
- TODLER: https://lup.lub.lu.se/record/55fcc32f-70f4-4fb1-a044-f28e7a57f015
- DeFiTainter, ISSTA'23: https://doi.org/10.1145/3597926.3598124 ; https://aminer.org/pub/64b4bafb3fda6d7f0651ec7a
- FlashDeFier: https://arxiv.org/html/2411.01230v2
- Clairvoyance, ASE'20: https://yuleisui.github.io/publications/ase20.pdf
- SliSE, FSE'24: https://arxiv.org/abs/2403.11254
- ReEP: https://arxiv.org/html/2402.09094v2
- SmartReco, ICSE'25: https://arxiv.org/abs/2409.18468
- SmartDagger, ISSTA'22: https://conf.researchr.org/details/issta-2022/issta-2022-technical-papers/38
- Reentrancy Detection in the Age of LLMs, 2026: https://arxiv.org/abs/2603.26497
- SAST tools "How far are we?", FSE'24: https://arxiv.org/html/2404.18186v3
- Cyfrin / Solodit audit checklist (checklist.json, read 2026-12-08): https://github.com/Cyfrin/audit-checklist
- SCSVS (v1.2 V2/V4/V9; 2.0 I5 DEX-AMM): https://github.com/ComposableSecurity/SCSVS
- OWASP SCWE index: https://scs.owasp.org/SCWE/
- OWASP Smart Contract Top 10 (2025 list; 2026 list via press coverage): https://owasp.org/projects/smart-contract-top-10 ; https://decrypt.co/358548/owasp-releases-2026-smart-contract-risk-list-led-by-credshields
- Trail of Bits token integration checklist: https://secure-contracts.com/development-guidelines/token_integration.html
- MetaTrust falcon: https://github.com/aquynh/falcon-metatrust
- Veridise Vanguard: https://docs.veridise.com/vanguard/detectors ; https://github.com/momo-ai/Vanguard
- Wake detectors (names): https://ackee.xyz/wake/docs/latest/static-analysis/detectors/reentrancy/
