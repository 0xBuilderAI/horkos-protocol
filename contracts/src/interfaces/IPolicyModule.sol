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

/// @title IPolicyModuleWithCalldata — Phase 2 post-hook that also sees calldata.
/// @notice The v1 post-hook cannot price an ERC-20 transfer (the amount lives
///         in calldata, where `value` is 0). Modules that must ACCOUNT for
///         executed calldata (spend recording, journaling) implement this
///         instead. The registry tries V2 first; a module without it (its
///         call reverts for lack of the function) or returning `handled ==
///         false` falls back to the v1 hook. Contract: a V2 post-hook that
///         records state must be infallible for inputs its pre-hook admitted
///         (see ERC20SpendModule) — a reverting V2 falls back to v1, so a
///         stateful module must never rely on v1 to record the same event.
interface IPolicyModuleWithCalldata {
    /// @return handled true if this module fully handled the notification
    ///         (the registry will NOT also call the v1 hook).
    function onIntentExecutedWithCalldata(
        uint256 policyId,
        address target,
        bytes4 selector,
        uint256 value,
        uint256 nonce,
        bytes calldata data
    ) external returns (bool handled);
}
