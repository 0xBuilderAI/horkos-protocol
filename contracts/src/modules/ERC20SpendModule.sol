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

interface IERC20Metadata {
    function decimals() external view returns (uint8);
}

/// @title ERC20SpendModule — Phase 2: per-token spend limits in smallest units.
/// @notice Horkos' first reference PolicyModule. The core registry limits the
///         *native value* attached to a call; that is meaningless for an
///         ERC-20 `transfer` (value == 0, amount hides in calldata). This
///         module closes that hole for ONE token per module instance:
///         it decodes the transfer amount out of calldata — in the token's
///         smallest unit — and enforces per-tx/per-day caps before execution,
///         recording spend after execution via the calldata post-hook.
/// @dev SECURITY NOTES:
///      - Decimals are read ONCE from the token at configuration time and the
///        caps are stored in smallest units. The contract never does float or
///        human-unit math. (A token whose decimals() result lies, or a proxy
///        token that later changes decimals, is outside this module's trust
///        model — the policy owner chooses the token.)
///      - Configuration is IMMUTABLE (one-shot, owner-only), mirroring core
///        policy immutability. To change caps: new module instance + new core
///        policy, i.e. a new public, owner-signed decision — never a silent edit.
///      - Only `transfer` / `transferFrom` to the configured token are passed;
///        every other selector on that token (approve, increaseAllowance, …)
///        is vetoed by this module even before the core denylist is consulted
///        for restricted policies. Native value attached to a token call is
///        also vetoed (it would otherwise be ETH sent to a token contract).
///      - Recording happens in the post-hook. The pre-hook has already proven
///        `amount <= cap - spent`, and execution is non-reentrant with no
///        interleaving, so the post-hook's window update cannot overflow or
///        fail after a successful transfer — it is infallible by construction.
contract ERC20SpendModule is IPolicyModule, IPolicyModuleWithCalldata {
    struct TokenSpendPolicy {
        address token;
        uint8 decimals; // recorded at configure time; caps are in these units
        uint256 maxSpendPerTx; // smallest unit of `token`
        uint256 maxSpendPerDay; // smallest unit of `token`
        uint256 windowStart;
        uint256 spentInWindow; // smallest unit of `token`
        bool configured;
    }

    error ZeroAddress();
    error InvalidToken(address token);
    error InvalidLimits();
    error NotPolicyOwner(uint256 policyId, address caller);
    error AlreadyConfigured(uint256 policyId);

    event ERC20SpendPolicyConfigured(
        uint256 indexed policyId, address indexed token, uint8 decimals, uint256 maxSpendPerTx, uint256 maxSpendPerDay
    );
    event ERC20SpendRecorded(uint256 indexed policyId, address indexed token, uint256 amount, uint256 spentInWindow);

    bytes4 private constant _TRANSFER = bytes4(0xa9059cbb); // transfer(address,uint256)
    bytes4 private constant _TRANSFER_FROM = bytes4(0x23b872dd); // transferFrom(address,address,uint256)
    uint256 private constant _ONE_DAY = 1 days;

    address public immutable registry;

    mapping(uint256 policyId => TokenSpendPolicy) private _policies;

    constructor(address registry_) {
        if (registry_ == address(0)) revert ZeroAddress();
        registry = registry_;
    }

    /// @notice One-shot, owner-only configuration. Caps are expected ALREADY
    ///         converted to smallest units by the caller (see the SDK's
    ///         `toSmallestUnit` — e.g. 100 USDC at 6 decimals = 100_000_000).
    function configurePolicy(uint256 policyId, address token, uint256 maxSpendPerTx, uint256 maxSpendPerDay)
        external
    {
        if (token == address(0)) revert ZeroAddress();
        TokenSpendPolicy storage c = _policies[policyId];
        if (c.configured) revert AlreadyConfigured(policyId);

        (address owner,,,,,,,) = IRegistryPolicyView(registry).getPolicy(policyId);
        if (msg.sender != owner) revert NotPolicyOwner(policyId, msg.sender);
        if (maxSpendPerTx == 0 || maxSpendPerDay < maxSpendPerTx) revert InvalidLimits();

        uint8 tokenDecimals;
        try IERC20Metadata(token).decimals() returns (uint8 d) {
            tokenDecimals = d;
        } catch {
            revert InvalidToken(token);
        }

        c.token = token;
        c.decimals = tokenDecimals;
        c.maxSpendPerTx = maxSpendPerTx;
        c.maxSpendPerDay = maxSpendPerDay;
        c.windowStart = block.timestamp;
        c.configured = true;

        emit ERC20SpendPolicyConfigured(policyId, token, tokenDecimals, maxSpendPerTx, maxSpendPerDay);
    }

    // ------------------------------------------------------------------ hooks

    function validateIntentPre(
        uint256 policyId,
        address,
        address,
        address target,
        bytes4 selector,
        uint256 value,
        bytes calldata data
    ) external view override returns (bool) {
        TokenSpendPolicy storage c = _policies[policyId];
        if (!c.configured) return true; // not our policy: core rules still apply
        if (target != c.token) return true; // rules are per-token; other targets unaffected
        if (value != 0) return false; // no ETH attached to token calls
        if (selector != _TRANSFER && selector != _TRANSFER_FROM) return false;

        (bool ok, uint256 amount) = _decodeAmount(selector, data);
        if (!ok || amount == 0) return false;
        if (amount > c.maxSpendPerTx) return false;
        uint256 spent = _effectiveSpent(c, block.timestamp);
        return amount <= c.maxSpendPerDay - spent;
    }

    /// @notice Records spend from the *executed* calldata (available only via
    ///         the Phase-2 calldata-aware post-hook — the v1 hook never sees it).
    function onIntentExecutedWithCalldata(
        uint256 policyId,
        address target,
        bytes4 selector,
        uint256,
        uint256,
        bytes calldata data
    ) external override returns (bool handled) {
        TokenSpendPolicy storage c = _policies[policyId];
        if (!c.configured || target != c.token) return false; // not ours: let v1 hook path run
        (bool ok, uint256 amount) = _decodeAmount(selector, data);
        if (!ok) return false;

        uint256 nowTs = block.timestamp;
        if (nowTs >= c.windowStart + _ONE_DAY) {
            c.windowStart = nowTs;
            c.spentInWindow = amount;
        } else {
            c.spentInWindow += amount;
        }
        emit ERC20SpendRecorded(policyId, c.token, amount, c.spentInWindow);
        return true;
    }

    /// @dev V1 hook intentionally empty: amount lives in calldata, which this
    ///      signature never receives. Recording is done by the V2 hook above.
    function onIntentExecuted(uint256, address, bytes4, uint256, uint256) external pure override {}

    // ------------------------------------------------------------------- views

    function getTokenSpendPolicy(uint256 policyId) external view returns (TokenSpendPolicy memory) {
        return _policies[policyId];
    }

    function spentInCurrentWindow(uint256 policyId) external view returns (uint256) {
        return _effectiveSpent(_policies[policyId], block.timestamp);
    }

    // --------------------------------------------------------------- internals

    function _effectiveSpent(TokenSpendPolicy storage c, uint256 nowTs) internal view returns (uint256) {
        if (!c.configured) return 0;
        if (nowTs >= c.windowStart + _ONE_DAY) return 0;
        return c.spentInWindow;
    }

    /// @dev transfer amount word sits at byte offset 36 (4 selector + 32 addr);
    ///      transferFrom at 68 (4 + 32 + 32). Length-checked before any read.
    function _decodeAmount(bytes4 selector, bytes calldata data) internal pure returns (bool ok, uint256 amount) {
        if (selector == _TRANSFER) {
            if (data.length < 68) return (false, 0);
            assembly {
                amount := calldataload(add(data.offset, 36))
            }
            return (true, amount);
        }
        if (selector == _TRANSFER_FROM) {
            if (data.length < 100) return (false, 0);
            assembly {
                amount := calldataload(add(data.offset, 68))
            }
            return (true, amount);
        }
        return (false, 0);
    }
}
