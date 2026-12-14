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

/// @dev Minimal Chainlink-style aggregator interface, defined locally (no
///      external dependency), mirroring AggregatorV3Interface.latestRoundData.
interface IChainlinkFeed {
    function latestRoundData()
        external
        view
        returns (uint80 roundId, int256 answer, uint256 startedAt, uint256 updatedAt, uint80 answeredInRound);
}

/// @title OraclePauseModule — Phase 5: strategy guardrail that pauses
///        (vetoes) guarded intents while oracle data is stale, incomplete,
///        non-positive, or deviating too far from the owner's reference price.
/// @notice Pattern-clone of ERC20SpendModule: veto-only pre-hook, empty v1
///         post-hook (nothing to record — the check is purely per-call).
///         `guardedTarget == address(0)` guards every target; otherwise only
///         calls to `guardedTarget` are oracle-checked and all other targets
///         pass through untouched (core rules still apply everywhere), so a
///         broken feed can only pause what the owner chose to guard.
/// @dev SECURITY NOTES:
///      - FAIL CLOSED on every bad-data condition, each vetoing the intent:
///        the feed call reverts; `updatedAt == 0` (never updated); a round
///        timestamped in the future; `answeredInRound < roundId` (incomplete
///        round); `block.timestamp - updatedAt > maxStalenessSeconds` (stale —
///        exactly `maxStalenessSeconds` old still passes); `answer <= 0`.
///      - Deviation (only when `referencePrice > 0`; a reference of 0 disables
///        the check entirely): |answer - referencePrice| exceeding
///        `maxDeviationBps` basis points OF THE REFERENCE vetoes. The
///        comparison is cross-multiplied (`diff * 10_000 > bps * reference`)
///        and strictly greater-than, so a deviation of exactly
///        `maxDeviationBps` passes and anything above it — by even one
///        smallest unit — fails. `referencePrice` is denominated in the
///        feed's own units (e.g. 8-decimal USD), same as `answer`.
///      - Configuration is IMMUTABLE (one-shot, owner-only), mirroring core
///        policy immutability. To change feed/limits: new module instance +
///        new core policy — never a silent edit, and never a loosening.
///      - A reverting feed makes the pre-hook return false (not revert) via
///        try/catch, so direct callers see a clean veto; the registry would
///        surface either outcome as ModuleRejected.
contract OraclePauseModule is IPolicyModule {
    struct OraclePausePolicy {
        address guardedTarget; // address(0) = guard all targets
        address feed;
        uint256 maxStalenessSeconds;
        int256 referencePrice; // feed units; <= 0 disables the deviation check
        uint256 maxDeviationBps;
        bool configured;
    }

    error ZeroAddress();
    error NotPolicyOwner(uint256 policyId, address caller);
    error AlreadyConfigured(uint256 policyId);

    event OraclePausePolicyConfigured(
        uint256 indexed policyId,
        address indexed guardedTarget,
        address indexed feed,
        uint256 maxStalenessSeconds,
        int256 referencePrice,
        uint256 maxDeviationBps
    );

    address public immutable registry;

    mapping(uint256 policyId => OraclePausePolicy) private _policies;

    constructor(address registry_) {
        if (registry_ == address(0)) revert ZeroAddress();
        registry = registry_;
    }

    /// @notice One-shot, owner-only configuration. `referencePrice == 0`
    ///         (or negative) disables the deviation check; staleness and
    ///         round-completeness checks always apply when configured.
    function configurePolicy(
        uint256 policyId,
        address guardedTarget,
        address feed,
        uint256 maxStalenessSeconds,
        int256 referencePrice,
        uint256 maxDeviationBps
    ) external {
        if (feed == address(0)) revert ZeroAddress();
        OraclePausePolicy storage c = _policies[policyId];
        if (c.configured) revert AlreadyConfigured(policyId);

        (address owner,,,,,,,) = IRegistryPolicyView(registry).getPolicy(policyId);
        if (msg.sender != owner) revert NotPolicyOwner(policyId, msg.sender);

        c.guardedTarget = guardedTarget;
        c.feed = feed;
        c.maxStalenessSeconds = maxStalenessSeconds;
        c.referencePrice = referencePrice;
        c.maxDeviationBps = maxDeviationBps;
        c.configured = true;

        emit OraclePausePolicyConfigured(
            policyId, guardedTarget, feed, maxStalenessSeconds, referencePrice, maxDeviationBps
        );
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
        OraclePausePolicy storage c = _policies[policyId];
        if (!c.configured) return true; // not our policy: core rules still apply
        if (c.guardedTarget != address(0) && target != c.guardedTarget) return true; // not guarded

        uint80 roundId;
        int256 answer;
        uint256 updatedAt;
        uint80 answeredInRound;
        try IChainlinkFeed(c.feed).latestRoundData() returns (
            uint80 roundId_, int256 answer_, uint256, uint256 updatedAt_, uint80 answeredInRound_
        ) {
            roundId = roundId_;
            answer = answer_;
            updatedAt = updatedAt_;
            answeredInRound = answeredInRound_;
        } catch {
            return false; // fail closed: a reverting/broken feed pauses guarded intents
        }

        if (updatedAt == 0) return false; // never updated
        uint256 nowTs = block.timestamp;
        if (updatedAt > nowTs) return false; // timestamped in the future: malformed
        if (answeredInRound < roundId) return false; // incomplete round
        if (nowTs - updatedAt > c.maxStalenessSeconds) return false; // stale (boundary inclusive)
        if (answer <= 0) return false; // non-positive price

        if (c.referencePrice > 0) {
            uint256 diff = answer >= c.referencePrice
                ? uint256(answer - c.referencePrice)
                : uint256(c.referencePrice - answer);
            // Cross-multiplied strict comparison: exactly maxDeviationBps
            // passes, anything greater fails. (Overflow reverts, which the
            // registry surfaces as a veto — fail closed either way.)
            if (diff * 10_000 > c.maxDeviationBps * uint256(c.referencePrice)) return false;
        }
        return true;
    }

    /// @dev V1 hook intentionally empty: this module records no state after
    ///      execution — the pre-hook is the whole guardrail.
    function onIntentExecuted(uint256, address, bytes4, uint256, uint256) external pure override {}

    // ------------------------------------------------------------------- views

    function getOraclePausePolicy(uint256 policyId) external view returns (OraclePausePolicy memory) {
        return _policies[policyId];
    }
}
