// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ComplianceAnchor} from "../src/ComplianceAnchor.sol";
import {Test} from "forge-std/Test.sol";

contract ComplianceAnchorTest is Test {
    ComplianceAnchor internal anchor;

    function setUp() public {
        anchor = new ComplianceAnchor();
    }

    function _pair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encodePacked(a, b)) : keccak256(abi.encodePacked(b, a));
    }

    function test_SubmitBatchAndVerifyInclusion() public {
        bytes32 leaf1 = keccak256(bytes("receipt-1"));
        bytes32 leaf2 = keccak256(bytes("receipt-2"));
        bytes32 leaf3 = keccak256(bytes("receipt-3"));
        bytes32 root12 = _pair(leaf1, leaf2);
        bytes32 root = _pair(root12, _pair(leaf3, leaf3)); // odd leaf duplicated

        uint256 batchIndex = anchor.submitBatch(root, 3);
        assertEq(batchIndex, 0);
        assertEq(anchor.batchCount(), 1);
        assertEq(anchor.totalReceiptsAnchored(), 3);

        ComplianceAnchor.Batch memory b = anchor.getBatch(0);
        assertEq(b.root, root);
        assertEq(b.receiptCount, 3);
        assertEq(b.firstReceiptIndex, 0);

        bytes32[] memory proof1 = new bytes32[](2);
        proof1[0] = leaf2;
        proof1[1] = _pair(leaf3, leaf3);
        assertTrue(anchor.verifyInclusion(leaf1, proof1, root));

        bytes32[] memory proof3 = new bytes32[](2);
        proof3[0] = leaf3;
        proof3[1] = root12;
        assertTrue(anchor.verifyInclusion(leaf3, proof3, root));

        // Tampered receipt must not verify.
        bytes32[] memory badProof = new bytes32[](2);
        badProof[0] = leaf3;
        badProof[1] = root12;
        assertTrue(!anchor.verifyInclusion(keccak256(bytes("receipt-9")), badProof, root));
    }

    function test_SecondBatchContinuesGlobalIndex() public {
        bytes32 root1 = keccak256(bytes("batch-1"));
        bytes32 root2 = keccak256(bytes("batch-2"));
        assertEq(anchor.submitBatch(root1, 10), 0);
        assertEq(anchor.submitBatch(root2, 5), 1);
        assertEq(anchor.totalReceiptsAnchored(), 15);
        assertEq(anchor.getBatch(1).firstReceiptIndex, 10);
    }

    function test_RejectsZeroRootAndZeroCount() public {
        vm.expectRevert(ComplianceAnchor.ZeroRoot.selector);
        anchor.submitBatch(bytes32(0), 1);
        vm.expectRevert(ComplianceAnchor.ZeroCount.selector);
        anchor.submitBatch(keccak256(bytes("x")), 0);
    }
}
