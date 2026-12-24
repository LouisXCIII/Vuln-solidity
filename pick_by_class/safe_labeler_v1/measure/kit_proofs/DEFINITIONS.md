# Definitions

Source: `human_gold_v1` definitions with louis's decisions A11 (2026-12-15) and A23 (2026-12-16) of `PREREG_agent_labels_v1.md`.

## Reentrancy
VULNERABLE if the function makes an external call that can hand control to an attacker (ETH call to an untrusted address, token transfer with hooks, call into a user-supplied contract) and state the attacker can exploit is updated after the call or read stale by a re-entered function, with no effective lock. A checks-effects-interactions violation on an admin-configured ERC20 is SAFE; it counts only when the token is user-supplied (A23). NOT: calls only to fixed trusted contracts, transfer/send with 2300 gas, functions with an effective nonReentrant.

## IntegerOU
VULNERABLE if an arithmetic operation can overflow/underflow and WRAP (Solidity < 0.8 without SafeMath on that operation, or inside `unchecked`, or an explicit narrowing cast / assembly arithmetic) with operands an untrusted user can influence, and the wrapped value matters (balances, amounts, bounds, allocations, timing). NOT: guarded by a preceding require/if, SafeMath, constants or owner-only / trusted-only operands, checked arithmetic of 0.8 and later (a revert is not a wrap).

## DoS
VULNERABLE if an attacker or ordinary user can make this function (or one depending on the state it writes) unusable for others for a long time: unbounded loops over user-growable collections, a revert in a loop on a send to an attacker-controlled recipient, strict equality on a balance anyone can change, an attacker-triggerable revert, gas griefing. NOT: admin-only growth with no realistic abuse, reverts that only hurt the caller.

