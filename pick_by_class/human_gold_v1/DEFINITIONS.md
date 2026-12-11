# Definitions for the human gold (read before rating)

For each item: decide whether THIS function contains a vulnerability of THE CLASS NAMED in its header. Judge from the code shown;
if the verdict depends on code that is not shown, answer UNSURE and say what is missing in the note. Do not look anything up in the
project, the dataset or any tool output. Write VULN, SAFE or UNSURE, a confidence, and an optional short note.

## IntegerOU
SWC-101. VULNERABLE if an arithmetic operation can overflow/underflow and WRAP (Solidity < 0.8 without SafeMath on that operation, or inside `unchecked`, or an explicit narrowing cast / assembly arithmetic) with operands a user can influence, and the wrapped value matters (balances, amounts, bounds, allocations, timing). NOT: guarded by a preceding require/if, SafeMath, constants/trusted-only operands, ≥0.8 checked arithmetic outside unchecked (a revert is not a wrap).

## Timestamp
SWC-116. VULNERABLE if block.timestamp / now gates an outcome by exact ==/!= (not a "last update == now → skip" guard), or on a window ≲15 minutes where a block producer's few-second influence changes who wins or gets paid. Timestamp used as RANDOMNESS also counts here. NOT: deadlines, sale windows, vesting, lock-ups, cooldowns in hours/days, timestamps only recorded.

## UnusedReturn
SWC-104 / CWE-252. VULNERABLE if the boolean return of an ERC20 transfer/transferFrom (raw, not SafeERC20), of address.send, or of a low-level call is ignored and the function goes on (e.g. updates accounting) as if it succeeded. NOT: SafeERC20, require(...) around it, the result captured and checked, calls whose failure reverts anyway.

## AccessControl
OWASP SC01 / SWC-105/106/115/124. VULNERABLE if an actor who should not be allowed can perform a privileged action through THIS function because an authorization check is missing, wrong (inverted, tx.origin, wrong variable, one path unchecked) or bypassable; includes unprotected initializers, acting on another user's assets without ownership/approval checks, callbacks that do not verify the caller, replayable signatures. NOT: functions that only affect the caller's own assets, permissionless-by-design actions, "the admin could rug" (centralization).

## TOD
SWC-114. VULNERABLE if the outcome of THIS function for its caller or another user depends on transaction order in a way an attacker can exploit by placing a transaction before/after/around a pending one: displacement (first-come claims, bids, answers), sandwich (swap/deposit/mint/redeem with no or a too-weak user bound: missing/zero minOut, missing deadline, bound computed on-chain from manipulable state), races (approve race, front-running a price or parameter change). NOT: accounting/logic bugs, access control, reentrancy.

## Reentrancy
SWC-107. VULNERABLE if the function makes an external call that can hand control to an attacker (ETH call to an untrusted address, token transfer with hooks ERC777/721/1155, call into a user-supplied contract) and state the attacker can exploit is updated after the call or read stale by a re-entered function, with no effective lock. NOT: calls only to fixed trusted contracts, transfer/send with 2300 gas, functions with an effective nonReentrant.

## DoS
SWC-113/128. VULNERABLE if an attacker or ordinary user can make this function (or one depending on the state it writes) unusable for others for a long time: unbounded loops over user-growable collections, a revert in a loop on a send to an attacker-controlled recipient, strict equality on a balance anyone can change, an attacker-triggerable revert, gas griefing. NOT: admin-only growth with no realistic abuse, reverts that only hurt the caller.

## BadRandomness
SWC-120. VULNERABLE if blockhash / block.number / block.difficulty / prevrandao / block.timestamp (or a hash of them) is used as a source of randomness that decides an outcome (winner, payout, draw, NFT traits). NOT: used only as an id/nonce, or only for deadlines.
