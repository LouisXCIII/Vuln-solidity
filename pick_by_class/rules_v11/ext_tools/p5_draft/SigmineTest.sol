// SPDX-License-Identifier: MIT
// Minimal stand-in for forge-std/Test.sol used by the sigmine P5 harnesses: only the cheatcodes and asserts they need, so a run needs
// no `forge install` (no network). Cheatcodes are served by Foundry at the fixed HEVM address.
pragma solidity ^0.8.13;

interface SigmineVm {
    function deal(address who, uint256 newBalance) external;
    function prank(address msgSender) external;
    function load(address target, bytes32 slot) external view returns (bytes32 data);
    function skip(bool skipTest) external;
    function snapshotState() external returns (uint256);     // save EVM state (for the two-ordering TOD harness)
    function revertToState(uint256 snapshotId) external returns (bool);
    function warp(uint256 newTimestamp) external;            // set block.timestamp (for the Timestamp warp-sensitivity harness)
}

abstract contract SigmineTest {
    SigmineVm internal constant vm = SigmineVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    bool public IS_TEST = true;

    function _fail(string memory why) internal pure { revert(why); }
    function assertTrue(bool c, string memory why) internal pure { if (!c) _fail(why); }
    function assertEq(uint256 a, uint256 b, string memory why) internal pure { if (a != b) _fail(why); }
    function assertGt(uint256 a, uint256 b, string memory why) internal pure { if (a <= b) _fail(why); }

    // Deploy the sample from its own creation bytecode (verify.py compiles it with its own solc and injects the hex). CREATE with no
    // constructor arguments; if creation reverts (e.g. a constructor that needs args), the test is skipped -> inconclusive, not "safe".
    function _deployFrom(bytes memory code) internal returns (address a) {
        assembly { a := create(0, add(code, 0x20), mload(code)) }
        if (a == address(0)) vm.skip(true);
    }
}
