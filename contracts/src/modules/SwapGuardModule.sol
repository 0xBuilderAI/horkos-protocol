// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IPolicyModule, IPolicyModuleWithCalldata} from "../interfaces/IPolicyModule.sol";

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

/// @title SwapGuardModule — Phase 3: guarded DEX swaps with owner-bound proceeds.
/// @notice Pattern-clone of ERC20SpendModule applied to ONE Uniswap-V2-style
///         router per module instance. The core registry limits the *native
///         value* attached to a call; that cannot price a token swap, so this
///         module decodes amountIn / path / recipient out of calldata — in
///         the input token's smallest unit — and enforces per-tx/per-day caps
///         before execution, recording spend after execution via the calldata
///         post-hook.
/// @dev SECURITY NOTES:
///      - Fail closed on the configured router: only the four exact-in V2
///        selectors pass; every other selector, and any short/malformed
///        calldata (bounds-checked before every read), is vetoed.
///      - D1 recipient rule: the decoded swap `to` MUST equal the policy
///        owner (the `owner` hook argument), so a compromised agent can never
///        sweep swap proceeds to itself. `amountOutMin` must be > 0 on all
///        four selectors (no zero-floor swaps), native value must be 0 on
///        token-in selectors, and on the ETH-in selector it IS amountIn
///        (must be > 0). Only the first/last path elements are checked —
///        intermediate hops are router-internal.
///      - ETH legs: for `swapExactETHForTokens` the first path element must
///        be the configured `weth` (spec §5.2; owners configuring an ETH-in
///        policy set `tokenIn == weth`, which the check also accepts). For
///        `swapExactTokensForETH` the last path element must be `weth`.
///      - Allowance flow (D2) is documented, not core-enforced: the router
///        pulls tokenIn via transferFrom from the registry, so the owner
///        funds the registry and performs a one-time, selector-restricted
///        `approve(router, cap)` intent (cap <= per-tx cap). Do NOT attach
///        ERC20SpendModule to the same token — it vetoes `approve`.
///      - Configuration is IMMUTABLE (one-shot, owner-only), mirroring core
///        policy immutability. The output allowlist *set* is owner-mutable
///        (tighten/loosen by explicit, event-logged owner action); the
///        `outputAllowlistEnabled` flag itself is fixed at configure time.
///      - Recording happens in the post-hook. The pre-hook has already proven
///        `amountIn <= cap - spent`, and execution is non-reentrant with no
///        interleaving, so the post-hook's window update cannot overflow or
///        fail after a successful swap — it is infallible by construction.
contract SwapGuardModule is IPolicyModule, IPolicyModuleWithCalldata {
    struct SwapPolicy {
        address router;
        address tokenIn;
        address weth;
        uint256 maxInPerTx; // smallest unit of `tokenIn`
        uint256 maxInPerDay; // smallest unit of `tokenIn`
        bool outputAllowlistEnabled;
        uint256 windowStart;
        uint256 spentInWindow; // smallest unit of `tokenIn`
        bool configured;
    }

    error ZeroAddress();
    error InvalidLimits();
    error NotPolicyOwner(uint256 policyId, address caller);
    error AlreadyConfigured(uint256 policyId);
    error NotConfigured(uint256 policyId);

    event SwapPolicyConfigured(
        uint256 indexed policyId,
        address indexed router,
        address indexed tokenIn,
        address weth,
        uint256 maxInPerTx,
        uint256 maxInPerDay,
        bool outputAllowlistEnabled
    );
    event AllowedOutputSet(uint256 indexed policyId, address indexed tokenOut, bool allowed);
    event SwapSpendRecorded(
        uint256 indexed policyId,
        address indexed router,
        address indexed tokenIn,
        uint256 amountIn,
        uint256 spentInWindow
    );

    bytes4 private constant _SWAP_TOKENS_FOR_TOKENS = bytes4(0x38ed1739);
    bytes4 private constant _SWAP_TOKENS_FOR_TOKENS_FEE = bytes4(0x5c11d795);
    bytes4 private constant _SWAP_ETH_FOR_TOKENS = bytes4(0x7ff36ab5);
    bytes4 private constant _SWAP_TOKENS_FOR_ETH = bytes4(0x18cbafe5);
    uint256 private constant _ONE_DAY = 1 days;

    address public immutable registry;

    mapping(uint256 policyId => SwapPolicy) private _policies;
    mapping(uint256 policyId => mapping(address tokenOut => bool)) private _allowedOutput;

    constructor(address registry_) {
        if (registry_ == address(0)) revert ZeroAddress();
        registry = registry_;
    }

    /// @notice One-shot, owner-only configuration. Caps are in the smallest
    ///         unit of `tokenIn`. `weth` is the canonical wrapped-native
    ///         address used to validate both ETH legs of a swap path.
    function configurePolicy(
        uint256 policyId,
        address router,
        address tokenIn,
        uint256 maxInPerTx,
        uint256 maxInPerDay,
        bool outputAllowlistEnabled,
        address weth
    ) external {
        if (router == address(0) || tokenIn == address(0) || weth == address(0)) {
            revert ZeroAddress();
        }
        SwapPolicy storage c = _policies[policyId];
        if (c.configured) revert AlreadyConfigured(policyId);

        (address owner,,,,,,,) = IRegistryPolicyView(registry).getPolicy(policyId);
        if (msg.sender != owner) revert NotPolicyOwner(policyId, msg.sender);
        if (maxInPerTx == 0 || maxInPerDay < maxInPerTx) revert InvalidLimits();

        c.router = router;
        c.tokenIn = tokenIn;
        c.weth = weth;
        c.maxInPerTx = maxInPerTx;
        c.maxInPerDay = maxInPerDay;
        c.outputAllowlistEnabled = outputAllowlistEnabled;
        c.windowStart = block.timestamp;
        c.configured = true;

        emit SwapPolicyConfigured(policyId, router, tokenIn, weth, maxInPerTx, maxInPerDay, outputAllowlistEnabled);
    }

    /// @notice Owner-only maintenance of the output allowlist. Useless unless
    ///         `outputAllowlistEnabled` was set at configure time, but kept
    ///         available either way for auditability of the set itself.
    function setAllowedOutput(uint256 policyId, address tokenOut, bool allowed) external {
        if (tokenOut == address(0)) revert ZeroAddress();
        SwapPolicy storage c = _policies[policyId];
        if (!c.configured) revert NotConfigured(policyId);

        (address owner,,,,,,,) = IRegistryPolicyView(registry).getPolicy(policyId);
        if (msg.sender != owner) revert NotPolicyOwner(policyId, msg.sender);

        _allowedOutput[policyId][tokenOut] = allowed;
        emit AllowedOutputSet(policyId, tokenOut, allowed);
    }

    // ------------------------------------------------------------------ hooks

    function validateIntentPre(
        uint256 policyId,
        address owner,
        address,
        address target,
        bytes4 selector,
        uint256 value,
        bytes calldata data
    ) external view override returns (bool) {
        SwapPolicy storage c = _policies[policyId];
        if (!c.configured) return true; // not our policy: core rules still apply
        if (target != c.router) return true; // rules are per-router; other targets unaffected
        return _validateRouterCall(policyId, owner, selector, value, data);
    }

    /// @dev Extracted to keep the hook's stack shallow. Caller has already
    ///      proven the policy is configured and `target == router`.
    function _validateRouterCall(uint256 policyId, address owner, bytes4 selector, uint256 value, bytes calldata data)
        internal
        view
        returns (bool)
    {
        // Fail closed on the configured router: exact-in V2 selectors only.
        bool isEthIn = selector == _SWAP_ETH_FOR_TOKENS;
        if (
            !isEthIn && selector != _SWAP_TOKENS_FOR_TOKENS && selector != _SWAP_TOKENS_FOR_TOKENS_FEE
                && selector != _SWAP_TOKENS_FOR_ETH
        ) return false;
        if (!isEthIn && value != 0) return false; // no ETH attached to token-in swaps

        (bool ok, uint256 amountIn, address first, address last) = _decodeChecked(selector, value, data, owner);
        if (!ok || amountIn == 0) return false;

        // Storage ref declared in this block only, to stay within stack limits.
        {
            SwapPolicy storage c = _policies[policyId];
            if (amountIn > c.maxInPerTx) return false;
            if (amountIn > c.maxInPerDay - _effectiveSpent(c, block.timestamp)) return false;

            if (isEthIn) {
                // Decoded tokenIn must be the configured WETH (an ETH-in policy
                // configures tokenIn == weth; accept that alias explicitly).
                if (first != c.weth && first != c.tokenIn) return false;
            } else if (first != c.tokenIn) {
                return false;
            }
            if (selector == _SWAP_TOKENS_FOR_ETH && last != c.weth) return false;
            if (c.outputAllowlistEnabled && !_allowedOutput[policyId][last]) return false;
        }
        return true;
    }

    /// @notice Records spend from the *executed* calldata (available only via
    ///         the Phase-2 calldata-aware post-hook — the v1 hook never sees it).
    function onIntentExecutedWithCalldata(
        uint256 policyId,
        address target,
        bytes4 selector,
        uint256 value,
        uint256,
        bytes calldata data
    ) external override returns (bool handled) {
        SwapPolicy storage c = _policies[policyId];
        if (!c.configured || target != c.router) return false; // not ours: let v1 hook path run
        (bool ok, uint256 amountIn,,,,) = _decodeSwap(selector, value, data);
        if (!ok || amountIn == 0) return false;

        uint256 nowTs = block.timestamp;
        if (nowTs >= c.windowStart + _ONE_DAY) {
            c.windowStart = nowTs;
            c.spentInWindow = amountIn;
        } else {
            c.spentInWindow += amountIn;
        }
        emit SwapSpendRecorded(policyId, c.router, c.tokenIn, amountIn, c.spentInWindow);
        return true;
    }

    /// @dev V1 hook intentionally empty: amountIn/path live in calldata, which
    ///      this signature never receives. Recording is done by the V2 hook above.
    function onIntentExecuted(uint256, address, bytes4, uint256, uint256) external pure override {}

    // ------------------------------------------------------------------- views

    function getSwapPolicy(uint256 policyId) external view returns (SwapPolicy memory) {
        return _policies[policyId];
    }

    function spentInCurrentWindow(uint256 policyId) external view returns (uint256) {
        return _effectiveSpent(_policies[policyId], block.timestamp);
    }

    function isAllowedOutput(uint256 policyId, address tokenOut) external view returns (bool) {
        return _allowedOutput[policyId][tokenOut];
    }

    // --------------------------------------------------------------- internals

    function _effectiveSpent(SwapPolicy storage c, uint256 nowTs) internal view returns (uint256) {
        if (!c.configured) return 0;
        if (nowTs >= c.windowStart + _ONE_DAY) return 0;
        return c.spentInWindow;
    }

    /// @dev Decode + D1 recipient rule (`to` must equal the policy owner) +
    ///      `amountOutMin > 0`, for the pre-hook. Split out to keep
    ///      `_validateRouterCall` within the stack limit.
    function _decodeChecked(bytes4 selector, uint256 value, bytes calldata data, address owner)
        internal
        pure
        returns (bool ok, uint256 amountIn, address first, address last)
    {
        uint256 amountOutMin;
        address to;
        (ok, amountIn, amountOutMin, to, first, last) = _decodeSwap(selector, value, data);
        if (!ok || to != owner || amountOutMin == 0) return (false, 0, address(0), address(0));
        return (true, amountIn, first, last);
    }

    function _word(bytes calldata data, uint256 offset) internal pure returns (uint256 w) {
        assembly {
            w := calldataload(add(data.offset, offset))
        }
    }

    /// @dev Decodes the `address[] path` dynamic argument. `offsetWordPos` is
    ///      the byte offset (from calldata start, selector included) of the
    ///      word holding the ABI offset; the offset itself is relative to the
    ///      start of the arguments block (data.offset + 4), per standard ABI.
    ///      Every position is bounds-checked before any read; dirty high
    ///      bytes in address words are rejected rather than masked.
    function _decodePath(bytes calldata data, uint256 offsetWordPos)
        internal
        pure
        returns (bool ok, address first, address last)
    {
        uint256 relOffset = _word(data, offsetWordPos);
        if (relOffset % 32 != 0) return (false, address(0), address(0));
        if (relOffset > data.length) return (false, address(0), address(0));
        uint256 lenPos = 4 + relOffset;
        if (lenPos + 32 > data.length) return (false, address(0), address(0));

        uint256 pathLen = _word(data, lenPos);
        if (pathLen < 2) return (false, address(0), address(0));
        // Overflow-free fit check: all elements must lie inside calldata.
        if (pathLen > (data.length - lenPos - 32) / 32) return (false, address(0), address(0));

        uint256 firstWord = _word(data, lenPos + 32);
        uint256 lastWord = _word(data, lenPos + 32 + 32 * (pathLen - 1));
        if (firstWord >> 160 != 0 || lastWord >> 160 != 0) return (false, address(0), address(0));
        return (true, address(uint160(firstWord)), address(uint160(lastWord)));
    }

    /// @dev Word offsets (selector included): token-in selectors —
    ///      amountIn at 4, amountOutMin at 36, pathOffset at 68, to at 100;
    ///      ETH-in selector — amountOutMin at 4, pathOffset at 36, to at 68, and
    ///      amountIn is the intent `value`. Length-checked before any read.
    function _decodeSwap(bytes4 selector, uint256 value, bytes calldata data)
        internal
        pure
        returns (bool ok, uint256 amountIn, uint256 amountOutMin, address to, address first, address last)
    {
        uint256 toWord;
        bool pathOk;
        if (selector == _SWAP_ETH_FOR_TOKENS) {
            if (data.length < 100) return (false, 0, 0, address(0), address(0), address(0));
            amountIn = value;
            amountOutMin = _word(data, 4);
            toWord = _word(data, 68);
            (pathOk, first, last) = _decodePath(data, 36);
        } else if (
            selector == _SWAP_TOKENS_FOR_TOKENS || selector == _SWAP_TOKENS_FOR_TOKENS_FEE
                || selector == _SWAP_TOKENS_FOR_ETH
        ) {
            if (data.length < 132) return (false, 0, 0, address(0), address(0), address(0));
            amountIn = _word(data, 4);
            amountOutMin = _word(data, 36);
            toWord = _word(data, 100);
            (pathOk, first, last) = _decodePath(data, 68);
        } else {
            return (false, 0, 0, address(0), address(0), address(0));
        }
        if (!pathOk) return (false, 0, 0, address(0), address(0), address(0));
        if (toWord >> 160 != 0) return (false, 0, 0, address(0), address(0), address(0));
        return (true, amountIn, amountOutMin, address(uint160(toWord)), first, last);
    }
}
