// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title ComplianceAnchor — Phase 2: onchain anchoring of compliance receipts.
/// @notice Horkos' differentiator is not limit enforcement (that is being
///         commoditized by ERC-7710 caveat enforcers and embedded-wallet
///         policy engines) — it is *portable, vendor-independent proof* that
///         an agent acted within policy. This contract anchors batches of
///         offchain compliance receipts (one Merkle root per batch) so that:
///           1. a receipt's existence and content are timestamped onchain,
///           2. no one — not the agent, not the verifier — can rewrite history,
///           3. any third party (DAO, marketplace, regulator, ERC-8004
///              reputation registry) can verify inclusion with a short proof.
/// @dev Permissionless by design: anchoring a root proves nothing about the
///      receipts underneath it except "these exact hashes existed at this
///      block". Validity comes from verifying each receipt's intent signature
///      + policy rules (see sdk/src/receipts.ts) and its inclusion proof here.
///      Anchoring is therefore safe to leave open — garbage roots are inert.
contract ComplianceAnchor {
    struct Batch {
        bytes32 root;
        uint256 receiptCount;
        uint256 firstReceiptIndex; // global index of this batch's first receipt
        address submitter;
        uint256 timestamp;
    }

    error ZeroRoot();
    error ZeroCount();

    event BatchAnchored(
        uint256 indexed batchIndex, bytes32 indexed root, uint256 receiptCount, uint256 firstReceiptIndex, address submitter
    );

    Batch[] private _batches;
    uint256 public totalReceiptsAnchored;

    /// @notice Anchor a batch of compliance receipts. Anyone may submit —
    ///         verifiers, relayers, the agents themselves, or third-party
    ///         indexers settling up for a period.
    function submitBatch(bytes32 merkleRoot, uint256 receiptCount) external returns (uint256 batchIndex) {
        if (merkleRoot == bytes32(0)) revert ZeroRoot();
        if (receiptCount == 0) revert ZeroCount();

        batchIndex = _batches.length;
        uint256 firstIndex = totalReceiptsAnchored;
        _batches.push(
            Batch({
                root: merkleRoot,
                receiptCount: receiptCount,
                firstReceiptIndex: firstIndex,
                submitter: msg.sender,
                timestamp: block.timestamp
            })
        );
        totalReceiptsAnchored = firstIndex + receiptCount;

        emit BatchAnchored(batchIndex, merkleRoot, receiptCount, firstIndex, msg.sender);
    }

    function getBatch(uint256 batchIndex) external view returns (Batch memory) {
        return _batches[batchIndex];
    }

    function batchCount() external view returns (uint256) {
        return _batches.length;
    }

    /// @notice Verify a receipt leaf against an anchored root.
    /// @dev Sorted-pair hashing (commutative): each step hashes the smaller
    ///      child first, so proofs need no left/right flags — and the TS
    ///      implementation in receipts.ts must mirror this exactly.
    function verifyInclusion(bytes32 leaf, bytes32[] calldata proof, bytes32 root) public pure returns (bool) {
        bytes32 computed = leaf;
        for (uint256 i = 0; i < proof.length; ++i) {
            bytes32 sibling = proof[i];
            computed = computed < sibling
                ? keccak256(abi.encodePacked(computed, sibling))
                : keccak256(abi.encodePacked(sibling, computed));
        }
        return computed == root;
    }
}
