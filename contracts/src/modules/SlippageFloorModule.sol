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

/// @title SlippageFloorModule — Phase 5: strategy guardrail requiring a
///        Uniswap-V2-style router call to carry `amountOutMin` at or above
///        a configured floor, so an agent cannot accept arbitrarily bad
///        execution on the guarded router.
/// @notice Pattern-clone of ERC20SpendModule: veto-only pre-hook, empty v1
///         post-hook (nothing to record — the check is purely per-call).
///         Only calls whose target is the configured `router` are checked;
///         every other target passes through untouched (core rules still
///         apply). This module is complementary to SwapGuardModule (caps +
///         recipient binding): it adds only the amountOutMin floor.
/// @dev SECURITY NOTES:
///      - FAIL CLOSED on the configured router: only the four exact-in V2
///        selectors pass the selector gate, and any other selector — however
///        long the calldata — is vetoed. Malformed/short calldata is vetoed
///        before any word is read (length-checked first).
///      - `amountOutMin` word offsets (selector included, mirroring
///        SwapGuardModule): token-in selectors (`swapExactTokensForTokens`
///        0x38ed1739, `...SupportingFeeOnTransferTokens` 0x5c11d795,
///        `swapExactTokensForETH` 0x18cbafe5) carry amountOutMin at word 2,
///        byte offset 36 (amountIn is word 1 at byte 4); the ETH-in selector
///        (`swapExactETHForTokens` 0x7ff36ab5) carries it at word 1, byte
///        offset 4. Equality with the floor passes (`>=`).
///      - Configuration is IMMUTABLE (one-shot, owner-only), mirroring core
///        policy immutability. To change the floor: new module instance +
///        new core policy — never a silent edit, and never a loosening.
///      - The floor is denominated in whatever unit the router's
///        amountOutMin uses (smallest unit of the output asset). Choosing
///        it is the policy owner's responsibility, like SwapGuard caps.
contract SlippageFloorModule is IPolicyModule {
    struct SlippageFloorPolicy {
        address router;
        uint256 floorAmountOutMin;
        bool configured;
    }

    error ZeroAddress();
    error NotPolicyOwner(uint256 policyId, address caller);
    error AlreadyConfigured(uint256 policyId);

    event SlippageFloorPolicyConfigured(uint256 indexed policyId, address indexed router, uint256 floorAmountOutMin);

    bytes4 private constant _SWAP_TOKENS_FOR_TOKENS = bytes4(0x38ed1739);
    bytes4 private constant _SWAP_TOKENS_FOR_TOKENS_FEE = bytes4(0x5c11d795);
    bytes4 private constant _SWAP_ETH_FOR_TOKENS = bytes4(0x7ff36ab5);
    bytes4 private constant _SWAP_TOKENS_FOR_ETH = bytes4(0x18cbafe5);

    address public immutable registry;

    mapping(uint256 policyId => SlippageFloorPolicy) private _policies;

    constructor(address registry_) {
        if (registry_ == address(0)) revert ZeroAddress();
        registry = registry_;
    }

    /// @notice One-shot, owner-only configuration of the guarded router and
    ///         the minimum acceptable `amountOutMin` (in the output asset's
    ///         smallest unit, as the router interprets it).
    function configurePolicy(uint256 policyId, address router, uint256 floorAmountOutMin) external {
        if (router == address(0)) revert ZeroAddress();
        SlippageFloorPolicy storage c = _policies[policyId];
        if (c.configured) revert AlreadyConfigured(policyId);

        (address owner,,,,,,,) = IRegistryPolicyView(registry).getPolicy(policyId);
        if (msg.sender != owner) revert NotPolicyOwner(policyId, msg.sender);

        c.router = router;
        c.floorAmountOutMin = floorAmountOutMin;
        c.configured = true;

        emit SlippageFloorPolicyConfigured(policyId, router, floorAmountOutMin);
    }

    // ------------------------------------------------------------------ hooks

    function validateIntentPre(
        uint256 policyId,
        address,
        address,
        address target,
        bytes4 selector,
        uint256,
        bytes calldata data
    ) external view override returns (bool) {
        SlippageFloorPolicy storage c = _policies[policyId];
        if (!c.configured) return true; // not our policy: core rules still apply
        if (target != c.router) return true; // rules are per-router; other targets unaffected

        (bool ok, uint256 amountOutMin) = _decodeAmountOutMin(selector, data);
        if (!ok) return false; // fail closed: unsupported selector / malformed calldata
        return amountOutMin >= c.floorAmountOutMin;
    }

    /// @dev V1 hook intentionally empty: this module records no state after
    ///      execution — the pre-hook is the whole guardrail.
    function onIntentExecuted(uint256, address, bytes4, uint256, uint256) external pure override {}

    // ------------------------------------------------------------------- views

    function getSlippageFloorPolicy(uint256 policyId) external view returns (SlippageFloorPolicy memory) {
        return _policies[policyId];
    }

    // --------------------------------------------------------------- internals

    /// @dev amountOutMin word offsets (selector included): token-in
    ///      selectors put amountOutMin at byte 36 (word 2; amountIn is word 1
    ///      at byte 4) and need >= 68 bytes; the ETH-in selector puts it at byte 4
    ///      (word 1) and needs >= 36 bytes. Length-checked before any read,
    ///      like ERC20SpendModule._decodeAmount. Every other selector is
    ///      rejected outright (false) — fail closed on the router.
    function _decodeAmountOutMin(bytes4 selector, bytes calldata data)
        internal
        pure
        returns (bool ok, uint256 amountOutMin)
    {
        if (selector == _SWAP_ETH_FOR_TOKENS) {
            if (data.length < 36) return (false, 0);
            assembly {
                amountOutMin := calldataload(add(data.offset, 4))
            }
            return (true, amountOutMin);
        }
        if (
            selector == _SWAP_TOKENS_FOR_TOKENS || selector == _SWAP_TOKENS_FOR_TOKENS_FEE
                || selector == _SWAP_TOKENS_FOR_ETH
        ) {
            if (data.length < 68) return (false, 0);
            assembly {
                amountOutMin := calldataload(add(data.offset, 36))
            }
            return (true, amountOutMin);
        }
        return (false, 0);
    }
}
