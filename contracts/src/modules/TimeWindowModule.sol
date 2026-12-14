// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IPolicyModule} from "../interfaces/IPolicyModule.sol";

/// @dev Minimal registry view — only `owner` is needed, to authorize configuration.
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

/// @title TimeWindowModule — Phase 5: strategy guardrail restricting intents
///        to an inclusive [windowStart, windowEnd] wall-clock window.
/// @notice Pattern-clone of ERC20SpendModule: veto-only pre-hook, empty v1
///         post-hook (nothing to record — the check is purely temporal).
///         `guardedTarget == address(0)` guards every target; otherwise only
///         calls to `guardedTarget` are window-checked and all other targets
///         pass through untouched (core rules still apply everywhere).
/// @dev SECURITY NOTES:
///      - Configuration is IMMUTABLE (one-shot, owner-only), mirroring core
///        policy immutability. To change the window: new module instance +
///        new core policy — never a silent edit, and never a loosening.
///      - Both window edges are inclusive: `windowStart <= block.timestamp
///        <= windowEnd` admits the intent.
///      - block.timestamp is miner/validator-influenced within seconds;
///        configs needing sub-minute precision should widen the window.
contract TimeWindowModule is IPolicyModule {
    struct TimeWindowPolicy {
        address guardedTarget; // address(0) = guard all targets
        uint256 windowStart;
        uint256 windowEnd;
        bool configured;
    }

    error ZeroAddress();
    error InvalidWindow();
    error NotPolicyOwner(uint256 policyId, address caller);
    error AlreadyConfigured(uint256 policyId);

    event TimeWindowPolicyConfigured(
        uint256 indexed policyId, address indexed guardedTarget, uint256 windowStart, uint256 windowEnd
    );

    address public immutable registry;

    mapping(uint256 policyId => TimeWindowPolicy) private _policies;

    constructor(address registry_) {
        if (registry_ == address(0)) revert ZeroAddress();
        registry = registry_;
    }

    /// @notice One-shot, owner-only configuration. `windowEnd` must be
    ///         strictly greater than `windowStart`.
    function configurePolicy(uint256 policyId, address guardedTarget, uint256 windowStart, uint256 windowEnd) external {
        TimeWindowPolicy storage c = _policies[policyId];
        if (c.configured) revert AlreadyConfigured(policyId);

        (address owner,,,,,,,) = IRegistryPolicyView(registry).getPolicy(policyId);
        if (msg.sender != owner) revert NotPolicyOwner(policyId, msg.sender);
        if (windowEnd <= windowStart) revert InvalidWindow();

        c.guardedTarget = guardedTarget;
        c.windowStart = windowStart;
        c.windowEnd = windowEnd;
        c.configured = true;

        emit TimeWindowPolicyConfigured(policyId, guardedTarget, windowStart, windowEnd);
    }

    // ------------------------------------------------------------------ hooks

    function validateIntentPre(
        uint256 policyId,
        address,
        address,
        address target,
        bytes4,
        uint256,
        bytes calldata
    ) external view override returns (bool) {
        TimeWindowPolicy storage c = _policies[policyId];
        if (!c.configured) return true; // not our policy: core rules still apply
        if (c.guardedTarget != address(0) && target != c.guardedTarget) return true; // not guarded
        uint256 nowTs = block.timestamp;
        return nowTs >= c.windowStart && nowTs <= c.windowEnd;
    }

    /// @dev V1 hook intentionally empty: this module records no state after
    ///      execution — the pre-hook is the whole guardrail.
    function onIntentExecuted(uint256, address, bytes4, uint256, uint256) external pure override {}

    // ------------------------------------------------------------------- views

    function getTimeWindowPolicy(uint256 policyId) external view returns (TimeWindowPolicy memory) {
        return _policies[policyId];
    }
}
