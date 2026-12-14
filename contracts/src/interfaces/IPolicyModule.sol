// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title IPolicyModule — ERC-7579-inspired pluggable policy hook.
/// @notice A module is attached by a Policy *owner* to their *own* policy only.
///         It can only make a valid intent stricter (reject it), never looser:
///         the core checks in PolicyRegistry always run regardless of modules.
///         There is intentionally NO global module registry and NO admin who
///         can attach a module to someone else's policy (no backdoor).
interface IPolicyModule {
    /// @notice Called before any state is mutated / any external call is made.
    /// @return ok false (or a revert) => the intent is rejected.
    function validateIntentPre(
        uint256 policyId,
        address owner,
        address agent,
        address target,
        bytes4 selector,
        uint256 value,
        bytes calldata data
    ) external view returns (bool ok);

    /// @notice Called after a successful execution. MUST be called through
    ///         try/catch by the registry: a failing post-hook may log, but
    ///         must never be able to unwind a completed transfer.
    function onIntentExecuted(
        uint256 policyId,
        address target,
        bytes4 selector,
        uint256 value,
        uint256 nonce
    ) external;
}
