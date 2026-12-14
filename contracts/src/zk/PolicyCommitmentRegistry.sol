// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @dev Minimal registry view — only `getPolicy` is needed, to authorize
///      registration (policy owner) and to snapshot core fields (D7).
///      Mirrors the pattern in ERC20SpendModule; the core PolicyRegistry
///      itself is unchanged.
interface IRegistryPolicyView {
    function getPolicy(uint256 policyId)
        external
        view
        returns (
            address owner,
            address agent,
            uint256 maxSpendPerTx,
            uint256 maxSpendPerDay,
            uint256 expiryTimestamp,
            uint256 windowStart,
            uint256 spentInWindow,
            bool revoked
        );
}

/// @title PolicyCommitmentRegistry — Horkos Phase 4: ZK commitment registry.
/// @notice Stores, per (policyId, asset), the Poseidon policy commitment,
///         allowlist root and initial spend state that the ZK compliance
///         circuit proves against (spec §5.2, decisions D5/D7/D8).
/// @dev SECURITY / TRUST NOTES (D7/D8):
///      - Registration is OWNER-ATTESTED: only the core policy's owner may
///        register or supersede, proved via the core registry's `getPolicy`
///        (the same pattern as ERC20SpendModule). There is no global admin.
///      - At registration the contract SNAPSHOTS the core policy fields
///        (caps, expiry, windowStart, spentInWindow) plus block.timestamp
///        into storage. Anyone can therefore compare a commitment opening
///        (caps/expiry revealed to themselves by the prover) against the
///        snapshot: `owner-attested` vs `matches-core-snapshot`. That
///        snapshot is the D7 public binding — the ZK layer hides the
///        allowlist set, amounts and salts, not the (already public) caps.
///      - Commitments are VERSIONED per (policyId, asset) (D8):
///        `registerCommitment` creates v1 exactly once; `supersedeCommitment`
///        (owner-only) creates vNext with a fresh snapshot and a new initial
///        spend state. Supersede is the ONLY recovery/reset path (e.g. a
///        skipped receipt broke the spend-state chain, D6) and it is fully
///        transparent via event. Nullifiers are NOT stored here — they live
///        in ZKComplianceVerifier and are shared across versions, so a
///        supersede can never resurrect a spent nullifier.
///      - asset == address(0) means the native asset; any other address is
///        an ERC-20 (D5). An unregistered (policyId, asset) simply has no
///        ZK mode.
contract PolicyCommitmentRegistry {
    struct Commitment {
        bytes32 policyCommitment;
        bytes32 allowlistRoot;
        bytes32 initialSpendState;
        bool registered;
        uint256 version;
        uint256 snapMaxPerTx; // core maxSpendPerTx at registration/supersede
        uint256 snapMaxPerDay; // core maxSpendPerDay at registration/supersede
        uint256 snapExpiry; // core expiryTimestamp at registration/supersede
        uint256 snapWindowStart; // core windowStart at registration/supersede
        uint256 snapSpent; // core spentInWindow at registration/supersede
        uint256 snapTimestamp; // block.timestamp at registration/supersede
    }

    error ZeroAddress();
    error InvalidCommitment();
    error NotPolicyOwner(uint256 policyId, address caller);
    error AlreadyRegistered(uint256 policyId, address asset);
    error NotRegistered(uint256 policyId, address asset);

    event CommitmentRegistered(
        uint256 indexed policyId,
        address indexed asset,
        uint256 version,
        bytes32 policyCommitment,
        bytes32 allowlistRoot,
        bytes32 initialSpendState
    );
    event CommitmentSuperseded(
        uint256 indexed policyId,
        address indexed asset,
        uint256 version,
        bytes32 policyCommitment,
        bytes32 allowlistRoot,
        bytes32 initialSpendState
    );

    address public immutable registry;

    // Keyed (policyId, asset) per D5: one commitment version chain per asset.
    mapping(uint256 policyId => mapping(address asset => Commitment)) private _commitments;

    constructor(address registry_) {
        if (registry_ == address(0)) revert ZeroAddress();
        registry = registry_;
    }

    /// @notice Register v1 commitment for (policyId, asset). Owner-only
    ///         (owner read from the core registry), one-shot per asset.
    ///         Snapshots core caps/expiry/window/spent at registration (D7).
    function registerCommitment(
        uint256 policyId,
        address asset,
        bytes32 policyCommitment,
        bytes32 allowlistRoot,
        bytes32 initialSpendState
    ) external {
        Commitment storage c = _commitments[policyId][asset];
        if (c.registered) revert AlreadyRegistered(policyId, asset);
        _requireOwner(policyId);
        _requireValid(policyCommitment, allowlistRoot, initialSpendState);

        c.policyCommitment = policyCommitment;
        c.allowlistRoot = allowlistRoot;
        c.initialSpendState = initialSpendState;
        c.registered = true;
        c.version = 1;
        _snapshot(policyId, c);

        emit CommitmentRegistered(policyId, asset, 1, policyCommitment, allowlistRoot, initialSpendState);
    }

    /// @notice Supersede (policyId, asset) with the next version: new
    ///         commitment, allowlist root and initial spend state, plus a
    ///         fresh core snapshot (D7/D8). Owner-only; the transparent
    ///         recovery path when a chain is broken (D6). Nullifiers in the
    ///         verifier are unaffected and remain spent forever.
    function supersedeCommitment(
        uint256 policyId,
        address asset,
        bytes32 newCommitment,
        bytes32 newAllowlistRoot,
        bytes32 newInitialSpendState
    ) external {
        Commitment storage c = _commitments[policyId][asset];
        if (!c.registered) revert NotRegistered(policyId, asset);
        _requireOwner(policyId);
        _requireValid(newCommitment, newAllowlistRoot, newInitialSpendState);

        c.policyCommitment = newCommitment;
        c.allowlistRoot = newAllowlistRoot;
        c.initialSpendState = newInitialSpendState;
        c.version += 1;
        _snapshot(policyId, c);

        emit CommitmentSuperseded(policyId, asset, c.version, newCommitment, newAllowlistRoot, newInitialSpendState);
    }

    /// @notice Current (latest-version) commitment + registration snapshot
    ///         for (policyId, asset). Unregistered keys return zeroes with
    ///         `registered == false` and `version == 0` (never reverts, so
    ///         callers can distinguish "no ZK mode" from a core error).
    function getCommitment(uint256 policyId, address asset)
        external
        view
        returns (
            bytes32 policyCommitment,
            bytes32 allowlistRoot,
            bytes32 initialSpendState,
            bool registered,
            uint256 version,
            uint256 snapMaxPerTx,
            uint256 snapMaxPerDay,
            uint256 snapExpiry,
            uint256 snapWindowStart,
            uint256 snapSpent,
            uint256 snapTimestamp
        )
    {
        Commitment storage c = _commitments[policyId][asset];
        return (
            c.policyCommitment,
            c.allowlistRoot,
            c.initialSpendState,
            c.registered,
            c.version,
            c.snapMaxPerTx,
            c.snapMaxPerDay,
            c.snapExpiry,
            c.snapWindowStart,
            c.snapSpent,
            c.snapTimestamp
        );
    }

    // --------------------------------------------------------------- internals

    function _requireOwner(uint256 policyId) internal view {
        (address owner,,,,,,,) = IRegistryPolicyView(registry).getPolicy(policyId);
        if (msg.sender != owner) revert NotPolicyOwner(policyId, msg.sender);
    }

    function _requireValid(bytes32 policyCommitment, bytes32 allowlistRoot, bytes32 initialSpendState) internal pure {
        if (policyCommitment == bytes32(0) || allowlistRoot == bytes32(0) || initialSpendState == bytes32(0)) {
            revert InvalidCommitment();
        }
    }

    /// @dev D7 snapshot: copy the core policy's public fields as they stand
    ///      NOW, so third parties can later check a commitment opening
    ///      against what core actually enforced at registration time.
    function _snapshot(uint256 policyId, Commitment storage c) internal {
        (,, uint256 maxPerTx, uint256 maxPerDay, uint256 expiry, uint256 windowStart, uint256 spentInWindow,) =
            IRegistryPolicyView(registry).getPolicy(policyId);
        c.snapMaxPerTx = maxPerTx;
        c.snapMaxPerDay = maxPerDay;
        c.snapExpiry = expiry;
        c.snapWindowStart = windowStart;
        c.snapSpent = spentInWindow;
        c.snapTimestamp = block.timestamp;
    }
}
