// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice VENDORED MINIMAL TEST SHIM — not the full foundry-rs/forge-std.
/// @dev `forge install foundry-rs/forge-std` was deliberately not run blind:
///      pulling an external codebase into a security-sensitive repo should be
///      a pinned, reviewed act. This shim implements ONLY the cheatcodes and
///      assertions Horkos's tests use (see README: swap in the real, pinned
///      forge-std before audit/mainnet). The cheatcode *semantics* come from
///      Foundry itself (HEVM address below); this file is only the Solidity
///      interface + assertion helpers.
interface Vm {
    function warp(uint256 newTimestamp) external;
    function addr(uint256 privateKey) external pure returns (address);
    function prank(address msgSender) external;
    function startPrank(address msgSender) external;
    function stopPrank() external;
    function deal(address account, uint256 newBalance) external;
    function sign(uint256 privateKey, bytes32 digest) external pure returns (uint8 v, bytes32 r, bytes32 s);
    function expectRevert(bytes calldata revertData) external;
    function expectRevert(bytes4 revertData) external;
    function envUint(string calldata name) external view returns (uint256 value);
    function envAddress(string calldata name) external view returns (address value);
    function startBroadcast(uint256 privateKey) external;
    function startBroadcast() external;
    function stopBroadcast() external;
}

abstract contract Test {
    // Canonical Foundry cheatcode address.
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    function assertTrue(bool condition) internal pure {
        if (!condition) revert("assertTrue failed");
    }

    function assertTrue(bool condition, string memory message) internal pure {
        if (!condition) revert(message);
    }

    function assertEq(uint256 a, uint256 b) internal pure {
        if (a != b) revert("assertEq(uint256) failed");
    }

    function assertEq(uint256 a, uint256 b, string memory message) internal pure {
        if (a != b) revert(message);
    }

    function assertEq(address a, address b) internal pure {
        if (a != b) revert("assertEq(address) failed");
    }

    function assertEq(bytes32 a, bytes32 b) internal pure {
        if (a != b) revert("assertEq(bytes32) failed");
    }
}
