# Definitions
"Stranger" = anybody without a role that the owner or deployer appoints. Judge the contract shown, as deployed. Harm that needs a malicious or careless owner does not count.

## TxOriginAuth
VULNERABLE if tx.origin is used as the identity that authorises something of value (owner or admin rights, moving somebody's assets), so that a malicious contract called by that person could do it in their name.
SAFE if tx.origin is only compared with msg.sender to keep contracts out, only logged, only a payer / refund / referral address, only used for limits or anti-bot lists, or if msg.sender is checked as well for the same right.

## DelegatecallUntrusted
VULNERABLE if a stranger can choose the address that receives the delegatecall, or can choose the call data to a target with code that then changes ownership, funds or the implementation.
SAFE if the target is fixed, set by the constructor or by a role, or the contract itself (multicall), or if only a role can reach the call. An ordinary proxy whose implementation only an admin can change is SAFE. A library helper is judged by the callers shown.

## UnprotectedSelfdestruct
VULNERABLE if a stranger can make the contract selfdestruct (open function, wrongly named constructor, open setter of the owner used in the check, open initializer).
SAFE if only a role can, or if destruction is the planned end of a throw-away contract and takes nothing from anybody.

## LockedEther
VULNERABLE if this function accepts and keeps ether in normal use and NO code of the contract can ever send ether out (transfer, send, call with value, selfdestruct, delegatecall, assembly, a payable call to another contract such as WETH, a router or a pool, a helper library). The page shows the whole contract.
SAFE if some way out exists, also one that only the owner can use, if the function always reverts on ether, or if it hands the ether on.

## SigReplay
VULNERABLE if a signature accepted by the contract can be used AGAIN in the same contract to gain something, because nothing shown stops a second use (no nonce, no used-hash mark, no state that makes the second call useless).
SAFE if a second use is stopped or gives nothing, or if the function is a helper whose shown callers stop it. If the only gap is that the message names neither the contract nor the chain (a replay in another deployment), answer SAFE and put the word CROSS in the note.

## ArbitrarySend
VULNERABLE if a stranger can make the contract send out ether or tokens that belong to the contract or to other people, to a receiver of the stranger's choice, without being entitled to them (no matching deposit, balance, purchase, allowance or signature).
SAFE if the caller only moves their own balance, their own payment or their own allowance, if a role is needed, or if the amount is what the caller is owed. A plain token transfer / transferFrom with the usual balance and allowance checks is SAFE.
