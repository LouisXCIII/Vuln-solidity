# Cloud T1 CANDIDATES for the local gate (2026-12-15, session confident-mendel)

**Status: candidates only.** None of these emits a label or enters a trainset until it passes the local agent-gold gate.
In this repository they are ANCHORS (tier C, `label_emit.ANCHOR_ONLY`; `DF_ARBITRARY_CALL` alone already labels
CallToUnknown in this branch's label_emit since G87 - please treat that as a candidate too, it is not gate-approved).

Code: branch `claude/confident-mendel-pqksv9`; detector code unchanged since commit b4d0e2e; this package's commit pins
the runner. Runner (no labels, firings only):

    source pick_by_class/rules_v11/env_prod.sh
    python3 -I pick_by_class/rules_v11/ext_tools/t1_candidates_run.py OUT.jsonl <files or project dirs>

Rows: `{path, pid, cl10, function_line, statement_line, solc}`; unparsable files are listed with `unparsed: true`.

## Common applicability (all four)

* Engine: `ctx_interproc_acc.Project` over the analysed file plus the files it imports (`acc_interproc_anchor.collect_files`:
  relative imports, nearest node_modules / lib, flattened verified-source names). Parse-only solc AST (`ctx_ast.get_ast`):
  >= 0.8 own parser; 0.6 / 0.7 newest 0.8 parser with the pragma blanked; < 0.6 `solc --ast-json` with imports blanked,
  falling back for 0.5 to the 0.8 parser (pragma blanked, `function (` -> `fallback (`, `byte` -> `byt_`, same length).
  0.4 multi-file projects that need imported names may not parse (listed as unparsed - not as negatives).
* Functions are analysed in the context of the project's LEAF contracts (what is deployed): calls resolved as in that
  instance (virtual dispatch, `super` after the defining contract), internal callees summarised (depth <= 4), storage
  pointers aliased to their state variable, calls inside `if` conditions visited.
* "Guarded" = a sender comparison that stops the call (require / `if (..) revert|throw|return` / `== msg.sender` around the
  effect), an `only*` modifier or a modifier whose body checks the sender, a modifier handed msg.sender, a role-check call
  handed msg.sender, or the same in a callee. A `!=` sender comparison that only chooses a branch is NOT a guard.
* "Locked" = a modifier matching `nonReentrant*|noReentran*|lock*|mutex|reentrancyGuard|guarded|whenNotLocked` on the function
  or on an internal callee on the path.

## Candidate 1 - DF_ARBITRARY_CALL (CallToUnknown)

* Source -> sink -> guard: SOURCE = the callee address of a low-level call comes from a caller-chosen parameter (through
  locals, casts, internal helpers) AND either the selector / calldata is caller-chosen (0.4 `call(bytes4(..), ..)` first
  argument, the encoder's first argument, or a bare bytes value) or the call is a delegatecall; SINK = `call`,
  `.call.value()()`, `.call{value:}`, `delegatecall`, `Address.functionCall*` (library or `using for`); GUARD = absent: the
  function is unguarded, does not always revert, and the callee parameter is not checked against state (`allowed[t]`,
  `t == stored`, a one-argument lookup that reads state; NOT isContract(t), NOT `!= 0` / `!= this`).
  Not firing by design: approveAndCall (fixed receiveApproval selector), `address(this).delegatecall` multicall,
  `encodeWithSelector(FIXED, ..)`.
* Dev numbers (code b4d0e2e), function level:
  | set | fires | of which class gold | P (Wilson 95%) | class gold total | notes |
  |---|---|---|---|---|---|
  | cve_v1 | 1 / 24,981 functions | 1 | 1.0 (.21-1.0) | 9 (one contract, ATN) | the one firing is ATN's custom_fallback transferFrom |
  | SmartBugs-curated (numbers only) | 4 / 1,062 | 0 | 0 (0-.49) | 0 CTU gold | precision not measurable (no gold) |
  | Salzano (numbers only) | 15 / 43,675 | 0 | 0 (0-.20) | 0 CTU gold | precision not measurable (no gold) |
  Real exploits (descriptive REACH, not precision): victim systems carrying the detector - CallToUnknown 7 / 11,
  OtherLogic control 21 / 203 -> lift = (7/11) / (21/203) = 6.2. Also fires in Reentrancy 6 / 31, read-only 2 / 6,
  AccessControl 1 / 26 systems.
* Data used in DESIGN (exclude these rows / families from gate and hold): cve_v1 ATN (0x461733c17b0755ca5649b6db08b3e213fcf22546)
  and the cve false positives read and fixed - Gnosis MultiSig submitTransaction copies (BouleICO, BoulePreSale,
  DivisibleForeverRose, BinaryOptionV2), approveAndCall tokens (EthHodler, HodlDAO, HedgeminerToken, GigaGivingICO);
  dfhl ChaingeFinance (MinterProxyV2 swap); DAppSCAN dev-half reads (PoolTogether LootBox executeCalls) - DAppSCAN may overlap
  sealed_test_v2, please check. dfhl_mech_v2 / v2b were used for measurement: do not reuse their incidents / families as hold.

## Candidate 2 - DF_REENTRANT_HOOK (Reentrancy)

* Source -> sink -> guard: SOURCE = control handed to msg.sender or a caller-chosen receiver: a value call forwarding gas
  (`.call{value:}`, 0.4 `.call.value()()`, sendValue, safeTransferETH; NOT transfer / send) or an ERC721 / ERC1155 / ERC777
  receiver hook (onERC721Received / onERC1155Received / tokensReceived, via _safeMint / safeTransferFrom / _safeTransfer /
  _mintBatch / transferAndCall / ERC777 send(to, amount, data); through the callee's body when it is in the project);
  SINK = after the hook, a write of a state variable that was READ before it (the hook call's own arguments count as read
  before); GUARD = absent: unguarded and unlocked (own or callee). Flash / swap callbacks are excluded (separate detector).
* Dev numbers, function level - the two precision figures, with denominators:
  | set | fires | Reentrancy gold among them | P (Wilson 95%) | Reentrancy gold total | recall |
  |---|---|---|---|---|---|
  | SmartBugs-curated (numbers only; 0.4.x, small, well known) | 23 / 1,062 | 21 | **.913** (.73-.98) | 31 | .677 |
  | Salzano (numbers only; lint-like gold) | 31 / 43,675 | 24 | **.774** (.60-.89) | 88 | .273 |
  | cve_v1 | 4 / 24,981 | 0 | - (no Reentrancy gold) | 0 | - |
  ".800" quoted earlier was Salzano at commit a41f14d (G88): 24 / 30; the G89-G96 infrastructure fixes added one non-gold
  firing (24 / 31 = .774). P = gold-labelled firing functions / firing functions; gold = the benchmark's own function-level
  annotation (SmartBugs directory labels / Salzano's), not agent gold.
  Real exploits: Reentrancy systems 3 / 31 vs OtherLogic 11 / 203 (lift 1.8); read-only 1 / 6.
* Data used in DESIGN: the local raters' VULN descriptions (LOCAL_RESULTS section 2: control to the caller before the update);
  cve reads ArtexToken (two copies), OpenLongevityPresale, IzubrToken (the read-before / write-after rule came from Izubr);
  SmartBugs and Salzano were used to decide that the hook tier joins Reentrancy tier A in this branch (numbers only, no
  source read) - they are in-sample for this candidate.

## Candidate 3 - DF_STALE_EXPOSED (Reentrancy, cross-contract)

* Source -> sink -> guard: SOURCE = a LOCKED function (own or callee lock) hands control to the caller (strong hook as in
  candidate 2, or an ERC20 transfer / transferFrom to the caller or a chosen receiver, including transfers encoded for a
  low-level call - `abi.encodeWithSelector(T.transfer.selector, to, amount)`); SINK = afterwards it writes state read before;
  GUARD (missing) = that state is readable OUTSIDE the lock: a public variable, or read (directly or through internal
  callees) by a public / external view or by an unlocked public function. Vocabulary: Pessimistic slitherin
  `pess-readonly-reentrancy`. Flash / swap callbacks excluded (UniswapV2Pair.swap would otherwise fire everywhere).
* Dev numbers: 0 firings on SmartBugs (1,062), cve (24,981), Salzano (43,675) - 0.4-era code has no locks; precision is
  NOT measured anywhere yet. Real exploits: Reentrancy systems 7 / 31 vs OtherLogic 19 / 203 -> lift 2.4 (it was 3.5 before
  storage-pointer aliasing, G96, made it see more writes in control systems). It also fires on 4 Compound forks exploited
  by price manipulation (the transfer-before-booking order exists in every Compound v2 fork).
* Data used in DESIGN: dfhl_mech_v2b Compound-fork incidents read while diagnosing - Rari Capital / Fei (CErc20 / CToken),
  Paribus (PErc20), Cream (CEther), Hundred (CErc20Delegator); XSURGE was NOT read. Exclude these incidents / families.

## Candidate 4 - DF_READONLY_PRICE (Reentrancy, read-only into another protocol) - NOT a universal T1

* Source -> sink -> guard: SOURCE = a public / external function (views included - the oracle's getPrice) reads a pool view
  that is inconsistent while that pool is inside a callback, at the protocol's own arity: Curve `get_virtual_price()`,
  `calc_withdraw_one_coin(amount, i)`, Balancer `getRate()`, `getPoolTokens(poolId)`, on another contract (not `this`);
  SINK = the value is the function's price; GUARD (missing) = no call anywhere in the hierarchy that trips the pool's lock
  first: withdraw_admin_fees, claim_admin_fees, remove_liquidity, ensureNotInVaultContext, manageUserBalance,
  checkReentrancy (ChainSecurity's Curve advisory 2022, Balancer's 2023 disclosure).
* Dev numbers: 6 read-only incidents (DeFiHackLabs 2016-2024 typed read-only): 2 / 6 systems (Sturdy, Sentiment); 2 / 2
  where the oracle's source is available - Conic, dForce, MidasCapital, Market lack the oracle source on Sourcify (3-6 of
  their 5-8 addresses have no source; Etherscan not available). Control 1 / 203, ordinary Reentrancy 0 / 31. cve: 2
  firings, 0 gold (no Reentrancy gold there; unread); SmartBugs / Salzano 0. n is very small: COVERAGE-LIMITED, not a
  universal T1; it only speaks for Curve / Balancer reads.
* Data used in DESIGN: all six read-only incidents above (examined after the first measurement), the cve crowdsales whose
  `exchangeRate.getRate("ETH")` caused the arity fix (PayToken, MainSale, InvestyPresale, FoxToken, MyToken,
  SubscriptionModuleImpl). Exclude these.

## Requests to the local session (please freeze in a prereg BEFORE sampling / rating)

1. Fresh firing sample of each candidate on the local corpus; decoy-mixed; family / project-disjoint dev and hold.
2. Exclude every gold item, every PROTECTED set, and every row / family listed above as design data, plus DAppSCAN dev-half
   audits (read in G83-G96) and all dfhl_mech_v1 / v2 / v2b incidents (used for measurement) from gate and hold.
3. msc (`ext_datasets_v1`) and CVE Smart Contracts are NOT usable for gate or hold until the formal machine has matched
   `ext_datasets_v1/dedup_handoff.jsonl` against hashes_v1.tsv and the protected sets.
4. dfhl numbers above are descriptive reach / lift; they do not replace the precision gate.
5. If a candidate has too few independent firings for the prereg's n, report it infeasible / underpowered - no loosened
   criterion, no SmartBugs / msc rescue. After the gate, the label-T1 decision is per candidate.
