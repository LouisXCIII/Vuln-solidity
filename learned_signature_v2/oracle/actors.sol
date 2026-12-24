// The two actors of run_reentrancy. Compiled once with solc 0.8.28 (paris, optimizer on); the runtime code is in actors.json.
pragma solidity ^0.8.0;

contract Attacker {          // slot 0: how often to enter again, 1: victim, 2: value, 3: control was given to us, 4: calldata length, 5: the call from inside succeeded, 100+: calldata
    fallback() external payable { assembly {
        function go() -> ok {
            let n := sload(4)
            for { let i := 0 } lt(i, n) { i := add(i, 32) } { mstore(add(0x200, i), sload(add(100, div(i, 32)))) }
            ok := call(gas(), sload(1), sload(2), 0x200, n, 0, 0)
        }
        if eq(caller(), origin()) {                      // the driver: run calldataload(0) times in a row
            let left := calldataload(0)
            for { } left { left := sub(left, 1) } { if iszero(go()) { break } }
            stop()
        }
        if gt(gas(), 60000) {
            sstore(3, 1)
            let again := sload(0)
            if again { sstore(0, sub(again, 1)) sstore(5, go()) }
        }
        mstore(0, and(calldataload(0), shl(224, 0xffffffff)))   // the receiver hooks want their own selector back
        return(0, 32)
    } }
}

contract Token {             // pays out in a ledger (slot = receiver) and tells the receiver, like ERC777
    fallback() external payable { assembly {
        let sel := shr(224, calldataload(0))
        let to := 0 let n := 0
        if eq(sel, 0xa9059cbb) { to := calldataload(4) n := calldataload(36) }
        if eq(sel, 0x23b872dd) { to := calldataload(36) n := calldataload(68) }
        if to {
            sstore(to, add(sload(to), n))
            if and(sload(0), iszero(eq(to, caller()))) { pop(call(gas(), to, 0, 0, 0, 0, 0)) }
            mstore(0, 1) return(0, 32)
        }
        if eq(sel, 0x70a08231) { mstore(0, exp(10, 24)) return(0, 32) }
        mstore(0, 1) return(0, 32)
    } }
}
