# Definitions

Source: `human_gold_v1` definitions with louis's decisions A11 (2026-12-15) and A23 (2026-12-16) of `PREREG_agent_labels_v1.md`.

## IntegerOU
VULNERABLE if an arithmetic operation can overflow/underflow and WRAP (Solidity < 0.8 without SafeMath on that operation, or inside `unchecked`, or an explicit narrowing cast / assembly arithmetic) with operands an untrusted user can influence, and the wrapped value matters (balances, amounts, bounds, allocations, timing). NOT: guarded by a preceding require/if, SafeMath, constants or owner-only / trusted-only operands, checked arithmetic of 0.8 and later (a revert is not a wrap).

## UnusedReturn
VULNERABLE if the boolean return of an ERC20 transfer/transferFrom (raw, not SafeERC20), of address.send, or of a low-level call is ignored and the function goes on as if it succeeded. Also VULNERABLE (A11): the dropped bool of a raw ERC20 transfer/transferFrom even when the token is fixed by the protocol or the path is admin-only; an unchecked send/call even when it is the last statement of the function. NOT: SafeERC20, require(...) around it, the result captured and checked, calls whose failure reverts anyway.

## Timestamp
VULNERABLE if block.timestamp / now gates an outcome by exact ==/!= (not a "last update == now, skip" guard), or on a window of about 15 minutes or less where a block producer's few-second influence changes who wins or gets paid. Timestamp used as RANDOMNESS also counts here. NOT: deadlines, sale windows, vesting, lock-ups, cooldowns in hours/days, timestamps only recorded.

## TOD
VULNERABLE if the outcome of THIS function for its caller or another user depends on transaction order in a way an attacker can exploit by placing a transaction before/after/around a pending one: displacement (first-come claims, bids, answers), sandwich (swap/deposit/mint/redeem with no or a too-weak user bound: missing/zero minOut, missing deadline, bound computed on-chain from manipulable state), races (the ERC20 approve race, front-running a price or parameter change). First-come displacement counts when an observer has an incentive to take the item first because the items differ in value (A23). An ERC4626 deposit/mint without a minShares bound is SAFE unless the code shows that the share price can be moved within the block (A23). NOT: accounting/logic bugs, access control, reentrancy.

## AccessControl
VULNERABLE if an actor who should not be allowed can perform a privileged action through THIS function because an authorization check is missing, wrong (inverted, tx.origin, wrong variable, one path unchecked) or bypassable; includes unprotected initializers (an initialize() with no initializer modifier, flag or other run-once guard that anyone can call on clone / upgradeable code, A23; one that has such a guard and so runs only once is SAFE, even if the first caller is not checked), acting on another user's assets without ownership/approval checks, callbacks that do not verify the caller, replayable signatures. NOT: functions that only affect the caller's own assets, permissionless-by-design actions, "the admin could rug" (centralization).

## Reentrancy
VULNERABLE if the function makes an external call that can hand control to an attacker (ETH call to an untrusted address, token transfer with hooks, call into a user-supplied contract) and state the attacker can exploit is updated after the call or read stale by a re-entered function, with no effective lock. A checks-effects-interactions violation on an admin-configured ERC20 is SAFE; it counts only when the token is user-supplied (A23). NOT: calls only to fixed trusted contracts, transfer/send with 2300 gas, functions with an effective nonReentrant.

## DoS
VULNERABLE if an attacker or ordinary user can make this function (or one depending on the state it writes) unusable for others for a long time: unbounded loops over user-growable collections, a revert in a loop on a send to an attacker-controlled recipient, strict equality on a balance anyone can change, an attacker-triggerable revert, gas griefing. NOT: admin-only growth with no realistic abuse, reverts that only hurt the caller.

## CallToUnknown
VULNERABLE if an untrusted caller controls the TARGET address or the CALLDATA (selector or arguments) of an external call or delegatecall made by THIS function on a path reachable without a gate, so the attacker can make the contract call arbitrary code or arbitrary functions with the contract's authority (its token approvals, balances, ETH, or its storage via delegatecall). NOT: calls to fixed, trusted or owner-set targets (proxy forwarding), callbacks that can only harm the caller, unchecked payers or receivers, gated or privileged functions, constructors.
