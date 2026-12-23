# Definitions

Calls: draft split of A11 into two classes (2026-12-22, not decided by louis). TOD: text used for rules_v15_tod.

## UncheckedCall
SWC-104, low-level calls. VULNERABLE if the success flag of a low-level call, delegatecall, staticcall, callcode or address.send is
ignored and the function goes on as if it had succeeded, even when the call is the last statement (A11). NOT: the flag is checked by
require / if / assert, returned to the caller, or the failure reverts anyway; address.transfer(amount), which reverts by itself.
Calls through a typed interface, such as token.transfer(to, amount), belong to UnusedReturn.

## UnusedReturn
SWC-104, ERC20 calls. VULNERABLE if the boolean returned by a raw ERC20 transfer / transferFrom is ignored and the function goes on as
if it had succeeded, even when the token is fixed by the protocol or the path is admin-only (A11). NOT: SafeERC20, the result
required, captured and checked, or returned to the caller; calls whose failure reverts anyway, including a balance compared before and
after. Low-level call / send belong to UncheckedCall. Not judged here: a token interface that declares no return value.

## TOD
SWC-114. VULNERABLE if an attacker who sees a pending transaction can place another one before, after or around it and so change the
outcome of THIS function for its caller or another user. Counts:
- the ERC20 approve race: approve() overwrites a non-zero allowance with no guard (A11);
- sandwich: a swap, deposit, mint or redeem whose amount depends on state that can be moved in the same block, with no user bound,
  a zero minimum, or a minimum computed on-chain from that same state;
- displacement: a first-come claim, bid or answer, when an observer has an incentive to take it first because the items differ in
  value (A23);
- front-running a price or parameter change that alters what a pending transaction pays or receives.
NOT: a missing deadline alone when a real minimum is enforced; an ERC4626 deposit / mint without minShares unless the code shows that
the share price can be moved within the block (A23); access control, accounting bugs or reentrancy. If the bound may sit in a helper
that is not shown, answer UNSURE (A17).
