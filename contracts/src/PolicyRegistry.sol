// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IPolicyModule, IPolicyModuleWithCalldata} from "./interfaces/IPolicyModule.sol";

/// @title PolicyRegistry — Horkos Protocol, Phase 1.
/// @author 0xBuilderAI
/// @notice Immutable source of truth for agent spending policies on Base.
///
/// @dev SECURITY MODEL (read before modifying):
/// 1. NO ADMIN. This contract has no owner, no proxy, no pause switch and no
///    upgrade path. The only privileged actor per policy is that policy's
///    `owner` (the user who created it), and they can only tighten their
///    own policy (revoke, restrict selectors) — never loosen another user's.
///    Limits are immutable after creation; to change them you revoke the old
///    policy and create a new one. This is deliberate: an "updateLimits"
///    function callable by a key is exactly the key an attacker wants.
/// 2. THE AGENT NEVER HOLDS FUNDS. The agent holds only a scoped *session
///    key* that can produce EIP-712 signatures over Intents. Funds live in
///    this registry, segregated per policyId (`policyBalance`). An intent
///    can only move money if (a) the session key signed it, (b) the target
///    is allowlisted, (c) value is within per-tx/per-day limits, (d) not
///    expired/revoked/replayed, and (e) every attached policy module agrees.
/// 3. CHECKS-EFFECTS-INTERACTIONS + REENTRANCY GUARD on every path that
///    makes an external call. Nonce is burned and the daily window is charged
///    *before* the target is called, so a reentrant target cannot replay
///    the same intent or double-spend the daily allowance.
/// 4. DECIMALS: limits are denominated in the *smallest unit* of the asset
///    (wei for ETH). The contract never sees human/float amounts, so there
///    is no rounding. Callers convert with parseUnits(amount, token.decimals())
///    on the SDK side (see sdk/src/agent-sdk.ts `toSmallestUnit`) and reject
///    numbers-as-floats outright. Phase 1 executes native value; an ERC-20
///    spend is a PolicyModule's job in Phase 2 (it decodes the transfer
///    amount in smallest units and applies the same limits).
contract PolicyRegistry {
    // ------------------------------------------------------------------
    // Types
    // ------------------------------------------------------------------

    struct Policy {
        address owner; // creator; only key that can revoke/deposit/withdraw
        address agent; // session-key signer; the ONLY address whose EIP-712
        //                signature is accepted for this policy
        uint256 maxSpendPerTx; // smallest unit (wei), > 0
        uint256 maxSpendPerDay; // smallest unit (wei), >= maxSpendPerTx
        uint256 expiryTimestamp; // unix seconds; intents die after this
        uint256 windowStart; // start of the current rolling 24h window
        uint256 spentInWindow; // spent since windowStart (smallest unit)
        bool revoked; // one-way; revocation is permanent by design
    }

    /// @notice The signed payload. Mirrors the EIP-712 type in agent-sdk.ts
    ///         EXACTLY — field order matters for the hash.
    /// @param timestamp Intent *deadline* (unix seconds), not creation time.
    ///        A deadline (vs. a timestamp equality check) tolerates clock
    ///        skew between agent/verifier/chain while still bounding replay.
    struct Intent {
        uint256 policyId;
        address targetContract;
        bytes4 functionSelector;
        bytes calldataPayload;
        uint256 value; // native wei attached to the call (smallest unit)
        uint256 timestamp; // deadline
        uint256 nonce; // unordered; each nonce usable once per policy
    }

    // ------------------------------------------------------------------
    // Errors (custom errors: cheaper than strings, and the off-chain
    // verifier can map selector -> machine-readable rejection reason)
    // ------------------------------------------------------------------

    error ZeroAddress();
    error InvalidLimits();
    error InvalidExpiry();
    error PolicyNotFound(uint256 policyId);
    error PolicyRevokedError(uint256 policyId);
    error PolicyExpired(uint256 policyId, uint256 expiry, uint256 nowTs);
    error NotPolicyOwner(uint256 policyId, address caller);
    error TargetNotAllowed(uint256 policyId, address target);
    error SelectorNotAllowed(uint256 policyId, address target, bytes4 selector);
    error DangerousSelector(bytes4 selector);
    error SelectorMismatch(bytes4 declared, bytes4 actual);
    error ExceedsMaxPerTx(uint256 value, uint256 maxSpendPerTx);
    error ExceedsDailyLimit(uint256 value, uint256 spent, uint256 maxSpendPerDay);
    error InsufficientPolicyBalance(uint256 policyId, uint256 value, uint256 balance);
    error IntentExpired(uint256 deadline, uint256 nowTs);
    error NonceAlreadyUsed(uint256 policyId, uint256 nonce);
    error InvalidSignatureSigner(address recovered, address expectedAgent);
    error InvalidSignatureLength(uint256 len);
    error InvalidSignatureV(uint8 v);
    error ModuleRejected(uint256 index, address module);
    error TooManyModules(uint256 count);
    error DuplicateModule(address module);
    error ModuleNotFound(address module);
    error TargetCallFailed(bytes returnData);

    // ------------------------------------------------------------------
    // Events
    // ------------------------------------------------------------------

    event PolicyCreated(
        uint256 indexed policyId,
        address indexed owner,
        address indexed agent,
        uint256 maxSpendPerTx,
        uint256 maxSpendPerDay,
        uint256 expiryTimestamp
    );
    event PolicyRevoked(uint256 indexed policyId, address indexed owner);
    event TargetAllowedSet(uint256 indexed policyId, address indexed target, bool allowed);
    event SelectorRestrictionsSet(uint256 indexed policyId, address indexed target, bool enabled);
    event SelectorAllowedSet(uint256 indexed policyId, address indexed target, bytes4 indexed selector, bool allowed);
    event PolicyModuleAdded(uint256 indexed policyId, address indexed module);
    event PolicyModuleRemoved(uint256 indexed policyId, address indexed module);
    event Deposited(uint256 indexed policyId, address indexed owner, uint256 amount, uint256 newBalance);
    event Withdrawn(uint256 indexed policyId, address indexed owner, address indexed to, uint256 amount);
    event IntentExecuted(
        uint256 indexed policyId,
        address indexed owner,
        address indexed agent,
        address target,
        bytes4 selector,
        uint256 value,
        uint256 nonce,
        bytes32 intentHash
    );

    // ------------------------------------------------------------------
    // Constants / EIP-712
    // ------------------------------------------------------------------

    bytes32 public constant INTENT_TYPEHASH =
        keccak256(
            "Intent(uint256 policyId,address targetContract,bytes4 functionSelector,bytes32 calldataHash,uint256 value,uint256 timestamp,uint256 nonce)"
        );
    bytes32 private constant _DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    // Selectors that can grant persistent spending power with value == 0.
    // A spend limit on `value` is meaningless if the agent can call
    // approve(attacker, type(uint256).max) on an allowed ERC-20 target.
    // These are blocked UNLESS the owner has explicitly enabled a per-target
    // selector allowlist and put the selector on it (an informed opt-in).
    bytes4 private constant _SELECTOR_APPROVE = bytes4(0x095ea7b3); // approve(address,uint256)
    bytes4 private constant _SELECTOR_SET_APPROVAL_FOR_ALL = bytes4(0xa22cb465); // setApprovalForAll(address,bool)
    bytes4 private constant _SELECTOR_INCREASE_ALLOWANCE = bytes4(0x39509351); // increaseAllowance(address,uint256)
    bytes4 private constant _SELECTOR_DECREASE_ALLOWANCE = bytes4(0xa457c2d7); // decreaseAllowance(address,uint256)

    uint256 private constant _ONE_DAY = 1 days;
    uint256 private constant _MAX_POLICY_LIFETIME = 3650 days; // 10y sanity cap
    uint256 private constant _MAX_TARGETS_PER_POLICY = 32; // bounds createPolicy gas
    uint256 private constant _MAX_MODULES_PER_POLICY = 8; // bounds hook-loop gas

    // secp256k1 group order / 2 — signatures with s above this are malleable
    // (a second valid signature for the same digest), so reject them.
    uint256 private constant _SECP256K1_N_HALF =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    // ------------------------------------------------------------------
    // Storage
    // ------------------------------------------------------------------

    uint256 private _nextPolicyId; // first policy gets id 1; id 0 = "none"

    mapping(uint256 policyId => Policy) private _policies;
    // Segregated native balance per policy. Funds are never pooled in a way
    // that lets one policy's intent spend another policy's deposit.
    mapping(uint256 policyId => uint256) public policyBalance;

    mapping(uint256 policyId => mapping(address target => bool)) private _allowedTargets;
    // Per-target, per-policy selector allowlist. `hasRestrictions == true`
    // means "ONLY these selectors may be called on this target".
    mapping(uint256 policyId => mapping(address target => bool)) public hasSelectorRestrictions;
    mapping(uint256 policyId => mapping(address target => mapping(bytes4 selector => bool))) public isSelectorAllowed;

    mapping(uint256 policyId => IPolicyModule[]) private _modules;
    mapping(uint256 policyId => mapping(uint256 nonce => bool)) public usedNonce;

    mapping(address owner => uint256[]) private _policyIdsByOwner;
    mapping(address agent => uint256[]) private _policyIdsByAgent;

    // NOTE on the domain separator: it is recomputed on every hash instead
    // of cached. A cache written in the constructor would silently break
    // after a chain fork (chainId is part of the separator); recomputing
    // costs one extra keccak256 — negligible next to the external call this
    // contract makes — and is fork-safe by construction.

    // Reentrancy guard (hand-rolled to avoid an external dependency;
    // 1 = unlocked, 2 = locked).
    uint256 private _status = 1;

    modifier nonReentrant() {
        if (_status == 2) revert _Reentrant();
        _status = 2;
        _;
        _status = 1;
    }

    error _Reentrant();

    // ------------------------------------------------------------------
    // Policy lifecycle (owner-only per policy; there is no global admin)
    // ------------------------------------------------------------------

    /// @notice Create an immutable spending policy for `agent` (a session key).
    /// @dev Limits set here can NEVER be raised afterwards. Owners who need
    ///      different limits revoke this policy and create a new one, which
    ///      is an auditable, user-signed event — not a silent key-held edit.
    function createPolicy(
        address agent,
        uint256 maxSpendPerTx,
        uint256 maxSpendPerDay,
        address[] calldata allowedTargets,
        uint256 expiryTimestamp
    ) external returns (uint256 policyId) {
        if (agent == address(0) || agent == address(this)) revert ZeroAddress();
        // Both limits must be positive and per-day must cover per-tx;
        // maxSpendPerDay == 0 meaning "unlimited" is exactly the foot-gun
        // this protocol exists to remove, so it is rejected, not coded.
        if (maxSpendPerTx == 0 || maxSpendPerDay < maxSpendPerTx) revert InvalidLimits();
        if (expiryTimestamp <= block.timestamp || expiryTimestamp > block.timestamp + _MAX_POLICY_LIFETIME) {
            revert InvalidExpiry();
        }
        if (allowedTargets.length == 0 || allowedTargets.length > _MAX_TARGETS_PER_POLICY) revert InvalidLimits();

        policyId = ++_nextPolicyId;
        Policy storage p = _policies[policyId];
        p.owner = msg.sender;
        p.agent = agent;
        p.maxSpendPerTx = maxSpendPerTx;
        p.maxSpendPerDay = maxSpendPerDay;
        p.expiryTimestamp = expiryTimestamp;
        p.windowStart = block.timestamp; // first 24h window starts now

        for (uint256 i = 0; i < allowedTargets.length; ++i) {
            address t = allowedTargets[i];
            if (t == address(0) || t == address(this)) revert ZeroAddress();
            _allowedTargets[policyId][t] = true;
            emit TargetAllowedSet(policyId, t, true);
        }

        _policyIdsByOwner[msg.sender].push(policyId);
        _policyIdsByAgent[agent].push(policyId);

        emit PolicyCreated(policyId, msg.sender, agent, maxSpendPerTx, maxSpendPerDay, expiryTimestamp);
    }

    /// @notice Permanently revoke a policy. One-way by design: there is no
    ///         un-revoke, because "temporarily compromised, then restored"
    ///         cannot be distinguished from attacker persistence on-chain.
    function revokePolicy(uint256 policyId) external {
        Policy storage p = _requirePolicy(policyId);
        if (p.owner != msg.sender) revert NotPolicyOwner(policyId, msg.sender);
        if (p.revoked) revert PolicyRevokedError(policyId);
        p.revoked = true;
        emit PolicyRevoked(policyId, msg.sender);
    }

    /// @notice Add/remove an allowed target. Tightening (removing) is always
    ///         safe; adding a target is owner-signed and event-logged.
    function setAllowedTarget(uint256 policyId, address target, bool allowed) external {
        Policy storage p = _requirePolicy(policyId);
        if (p.owner != msg.sender) revert NotPolicyOwner(policyId, msg.sender);
        if (target == address(0) || target == address(this)) revert ZeroAddress();
        _allowedTargets[policyId][target] = allowed;
        emit TargetAllowedSet(policyId, target, allowed);
    }

    /// @notice Enable/disable the per-target selector allowlist for a target.
    ///         Enabling is the informed opt-in that also re-enables blocked
    ///         selectors the owner explicitly lists (e.g. a legit approve).
    function setSelectorRestrictionsEnabled(uint256 policyId, address target, bool enabled) external {
        Policy storage p = _requirePolicy(policyId);
        if (p.owner != msg.sender) revert NotPolicyOwner(policyId, msg.sender);
        if (!_allowedTargets[policyId][target]) revert TargetNotAllowed(policyId, target);
        hasSelectorRestrictions[policyId][target] = enabled;
        emit SelectorRestrictionsSet(policyId, target, enabled);
    }

    function setSelectorAllowed(uint256 policyId, address target, bytes4 selector, bool allowed) external {
        Policy storage p = _requirePolicy(policyId);
        if (p.owner != msg.sender) revert NotPolicyOwner(policyId, msg.sender);
        if (!_allowedTargets[policyId][target]) revert TargetNotAllowed(policyId, target);
        isSelectorAllowed[policyId][target][selector] = allowed;
        emit SelectorAllowedSet(policyId, target, selector, allowed);
    }

    /// @notice Attach an ERC-7579-style policy module to YOUR policy.
    ///         Modules can only veto (see IPolicyModule). Capped at 8 so the
    //          hook loop has a bounded, predictable gas cost.
    function addPolicyModule(uint256 policyId, address module) external {
        Policy storage p = _requirePolicy(policyId);
        if (p.owner != msg.sender) revert NotPolicyOwner(policyId, msg.sender);
        if (module == address(0) || module == address(this)) revert ZeroAddress();
        IPolicyModule[] storage mods = _modules[policyId];
        if (mods.length >= _MAX_MODULES_PER_POLICY) revert TooManyModules(mods.length);
        for (uint256 i = 0; i < mods.length; ++i) {
            if (address(mods[i]) == module) revert DuplicateModule(module);
        }
        mods.push(IPolicyModule(module));
        emit PolicyModuleAdded(policyId, module);
    }

    function removePolicyModule(uint256 policyId, address module) external {
        Policy storage p = _requirePolicy(policyId);
        if (p.owner != msg.sender) revert NotPolicyOwner(policyId, msg.sender);
        IPolicyModule[] storage mods = _modules[policyId];
        uint256 len = mods.length;
        for (uint256 i = 0; i < len; ++i) {
            if (address(mods[i]) == module) {
                // swap-and-pop: O(1) removal; order of hooks is not semantic
                mods[i] = mods[len - 1];
                mods.pop();
                emit PolicyModuleRemoved(policyId, module);
                return;
            }
        }
        revert ModuleNotFound(module);
    }

    // ------------------------------------------------------------------
    // Funding (segregated per policy; only the owner moves their money)
    // ------------------------------------------------------------------

    function deposit(uint256 policyId) external payable {
        Policy storage p = _requirePolicy(policyId);
        if (p.owner != msg.sender) revert NotPolicyOwner(policyId, msg.sender);
        if (msg.value == 0) revert InvalidLimits();
        policyBalance[policyId] += msg.value;
        emit Deposited(policyId, msg.sender, msg.value, policyBalance[policyId]);
    }

    /// @notice Owner-only withdrawal, incl. after revocation/expiry, so a
    ///         revoked policy's funds are never trapped. The agent and any
    ///         relayer have no path to this function ("backdoor"-free).
    function withdraw(uint256 policyId, uint256 amount, address to) external nonReentrant {
        Policy storage p = _requirePolicy(policyId);
        if (p.owner != msg.sender) revert NotPolicyOwner(policyId, msg.sender);
        if (to == address(0)) revert ZeroAddress();
        if (amount == 0 || amount > policyBalance[policyId]) revert InsufficientPolicyBalance(policyId, amount, policyBalance[policyId]);
        policyBalance[policyId] -= amount; // effects before interaction
        (bool ok, bytes memory ret) = to.call{value: amount}("");
        if (!ok) {
            if (ret.length > 0) {
                assembly {
                    revert(add(ret, 32), mload(ret))
                }
            }
            revert TargetCallFailed(ret);
        }
        emit Withdrawn(policyId, p.owner, to, amount);
    }

    // ------------------------------------------------------------------
    // Core: validation + execution
    // ------------------------------------------------------------------

    /// @notice View-only compliance check (used by the off-chain verifier via
    ///         eth_call, and by integrators). Reverts with a specific error
    ///         on the FIRST failed rule; returns true only if all pass.
    ///         NOTE: a passing validateIntent is not a reservation — only
    ///         verifyAndExecuteIntent atomically charges the daily window.
    function validateIntent(Intent memory intent, bytes memory signature) external view returns (bool) {
        _validate(intent, signature);
        return true;
    }

    /// @notice Validate, charge, and execute an agent intent in one atomic,
    ///         non-reentrant step. Callable by anyone (the verifier/relayer)
    ///         because the agent's signature — not msg.sender — authorises it.
    ///         Funds come from the policy's segregated balance, never from
    ///         the caller and never from the agent.
    function verifyAndExecuteIntent(Intent memory intent, bytes memory signature)
        external
        nonReentrant
        returns (bytes memory returnData)
    {
        Policy storage p = _validate(intent, signature); // all checks + module pre-hooks

        // --- Effects (before any external call to `target`) ---
        bytes32 hash = _hashIntent(intent);
        usedNonce[intent.policyId][intent.nonce] = true;

        uint256 nowTs = block.timestamp;
        if (nowTs >= p.windowStart + _ONE_DAY) {
            p.windowStart = nowTs;
            p.spentInWindow = intent.value;
        } else {
            p.spentInWindow += intent.value; // checked arithmetic (0.8.x)
        }
        policyBalance[intent.policyId] -= intent.value;

        emit IntentExecuted(
            intent.policyId, p.owner, p.agent, intent.targetContract, intent.functionSelector, intent.value, intent.nonce, hash
        );

        // --- Interaction ---
        (bool ok, bytes memory ret) = intent.targetContract.call{value: intent.value}(intent.calldataPayload);
        if (!ok) {
            // Whole tx reverts => every effect above rolls back. The intent
            // is therefore NOT burned by a failing target, and the agent may
            // retry with corrected calldata (same nonce, new signature).
            if (ret.length > 0) {
                assembly {
                    revert(add(ret, 32), mload(ret))
                }
            }
            revert TargetCallFailed(ret);
        }

        _notifyModules(intent);

        return ret;
    }

    /// @dev Extracted from verifyAndExecuteIntent to keep its stack shallow.
    ///      Post-hooks are failure-isolated (try/catch) so a broken logger can
    ///      never unwind a completed transfer. Phase-2 modules that account
    ///      from calldata (e.g. ERC20SpendModule) are tried via the V2 hook
    ///      first; modules without it — the call reverts for lack of the
    ///      function — or returning handled == false fall back to the V1 hook.
    function _notifyModules(Intent memory intent) internal {
        IPolicyModule[] storage mods = _modules[intent.policyId];
        for (uint256 i = 0; i < mods.length; ++i) {
            try IPolicyModuleWithCalldata(address(mods[i])).onIntentExecutedWithCalldata(
                intent.policyId,
                intent.targetContract,
                intent.functionSelector,
                intent.value,
                intent.nonce,
                intent.calldataPayload
            ) returns (bool handled) {
                if (!handled) {
                    try mods[i].onIntentExecuted(
                        intent.policyId, intent.targetContract, intent.functionSelector, intent.value, intent.nonce
                    ) {} catch {}
                }
            } catch {
                try mods[i].onIntentExecuted(
                    intent.policyId, intent.targetContract, intent.functionSelector, intent.value, intent.nonce
                ) {} catch {}
            }
        }
    }

    /// @dev Every rule, in cheap-to-expensive order. Used by BOTH the view
    ///      path and the executing path so they can never drift apart.
    function _validate(Intent memory intent, bytes memory signature) internal view returns (Policy storage p) {
        p = _requirePolicy(intent.policyId);
        uint256 nowTs = block.timestamp;

        if (p.revoked) revert PolicyRevokedError(intent.policyId);
        if (nowTs > p.expiryTimestamp) revert PolicyExpired(intent.policyId, p.expiryTimestamp, nowTs);
        if (intent.timestamp == 0 || nowTs > intent.timestamp) revert IntentExpired(intent.timestamp, nowTs);

        address target = intent.targetContract;
        // Calling ourselves would let an intent reach deposit/withdraw/
        // revoke/selector setters — msg.sender there would be this contract.
        if (target == address(0) || target == address(this)) revert ZeroAddress();
        if (!_allowedTargets[intent.policyId][target]) revert TargetNotAllowed(intent.policyId, target);

        // Declared selector must match the payload actually being sent,
        // otherwise the signed intent and the executed call can differ.
        bytes4 actualSelector = _payloadSelector(intent.calldataPayload);
        if (actualSelector != intent.functionSelector) {
            revert SelectorMismatch(intent.functionSelector, actualSelector);
        }

        if (hasSelectorRestrictions[intent.policyId][target]) {
            if (!isSelectorAllowed[intent.policyId][target][intent.functionSelector]) {
                revert SelectorNotAllowed(intent.policyId, target, intent.functionSelector);
            }
        } else if (_isDangerousSelector(intent.functionSelector)) {
            revert DangerousSelector(intent.functionSelector);
        }

        // Limits are in smallest units. Compare as
        // `value > allowance - spent` rather than `spent + value > allowance`
        // so the check itself can never overflow.
        if (intent.value > p.maxSpendPerTx) revert ExceedsMaxPerTx(intent.value, p.maxSpendPerTx);
        uint256 spent = _effectiveSpent(p, nowTs);
        if (intent.value > p.maxSpendPerDay - spent) {
            revert ExceedsDailyLimit(intent.value, spent, p.maxSpendPerDay);
        }

        if (intent.value > policyBalance[intent.policyId]) {
            revert InsufficientPolicyBalance(intent.policyId, intent.value, policyBalance[intent.policyId]);
        }

        if (usedNonce[intent.policyId][intent.nonce]) revert NonceAlreadyUsed(intent.policyId, intent.nonce);

        address recovered = _recoverSigner(_hashIntent(intent), signature);
        if (recovered != p.agent) revert InvalidSignatureSigner(recovered, p.agent);

        _checkModules(intent, p.owner, p.agent);
    }

    /// @dev Extracted to keep _validate's stack shallow. Pluggable modules
    ///      run LAST among checks: external, view-only, and only able to
    ///      veto. A revert inside a module is surfaced as ModuleRejected
    ///      for that index, not as an opaque failure.
    function _checkModules(Intent memory intent, address owner, address agent) internal view {
        IPolicyModule[] storage mods = _modules[intent.policyId];
        for (uint256 i = 0; i < mods.length; ++i) {
            try mods[i].validateIntentPre(
                intent.policyId, owner, agent, intent.targetContract, intent.functionSelector, intent.value, intent.calldataPayload
            ) returns (bool moduleOk) {
                if (!moduleOk) revert ModuleRejected(i, address(mods[i]));
            } catch {
                revert ModuleRejected(i, address(mods[i]));
            }
        }
    }

    // ------------------------------------------------------------------
    // EIP-712 / signature recovery
    // ------------------------------------------------------------------

    function domainSeparator() public view returns (bytes32) {
        return _computeDomainSeparator();
    }

    function _computeDomainSeparator() internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                _DOMAIN_TYPEHASH,
                keccak256(bytes("Horkos PolicyRegistry")),
                keccak256(bytes("1")),
                block.chainid,
                address(this)
            )
        );
    }

    /// @notice Hash an intent exactly as the SDK signs it (exposed so tests,
    ///         the verifier, and future ZK circuits share one definition).
    function getIntentHash(Intent memory intent) public view returns (bytes32) {
        return _hashIntent(intent);
    }

    function _hashIntent(Intent memory intent) internal view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                INTENT_TYPEHASH,
                intent.policyId, // binds signature to ONE policy: an intent
                // signed for policy A can never be replayed against policy B
                // even if both share the same agent/session key.
                intent.targetContract,
                intent.functionSelector,
                keccak256(intent.calldataPayload),
                intent.value,
                intent.timestamp,
                intent.nonce
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    /// @notice Recover the signer of an intent (verifier convenience).
    function recoverSignerFromIntent(Intent memory intent, bytes memory signature) public view returns (address) {
        return _recoverSigner(_hashIntent(intent), signature);
    }

    function _recoverSigner(bytes32 digest, bytes memory signature) internal view returns (address) {
        if (signature.length != 65) revert InvalidSignatureLength(signature.length);
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := mload(add(signature, 32))
            s := mload(add(signature, 64))
            v := byte(0, mload(add(signature, 96)))
        }
        // Reject malleable (r, n-s, flipped-v) twins of a valid signature.
        if (uint256(s) > _SECP256K1_N_HALF) revert InvalidSignatureSigner(address(0), msg.sender);
        if (v != 27 && v != 28) revert InvalidSignatureV(v);
        address signer = ecrecover(digest, v, r, s);
        if (signer == address(0)) revert InvalidSignatureSigner(address(0), msg.sender);
        return signer;
    }

    // ------------------------------------------------------------------
    // Views
    // ------------------------------------------------------------------

    function getPolicy(uint256 policyId) external view returns (Policy memory) {
        return _requirePolicy(policyId);
    }

    function policyCount() external view returns (uint256) {
        return _nextPolicyId;
    }

    function getPolicyIdsByOwner(address owner) external view returns (uint256[] memory) {
        return _policyIdsByOwner[owner];
    }

    function getPolicyIdsByAgent(address agent) external view returns (uint256[] memory) {
        return _policyIdsByAgent[agent];
    }

    function isAllowedTarget(uint256 policyId, address target) external view returns (bool) {
        _requirePolicy(policyId);
        return _allowedTargets[policyId][target];
    }

    function getPolicyModules(uint256 policyId) external view returns (address[] memory out) {
        _requirePolicy(policyId);
        IPolicyModule[] storage mods = _modules[policyId];
        out = new address[](mods.length);
        for (uint256 i = 0; i < mods.length; ++i) {
            out[i] = address(mods[i]);
        }
    }

    /// @notice Spend in the current rolling window; 0 if the window expired.
    ///         "Rolling" = a new 24h window starts at the first spend after
    ///         the previous window ends (not at calendar midnight), which is
    ///         the enforceable on-chain interpretation without a checkpoint
    ///         queue whose storage grows unboundedly.
    function spentInCurrentWindow(uint256 policyId) external view returns (uint256) {
        return _effectiveSpent(_requirePolicy(policyId), block.timestamp);
    }

    function remainingDailyAllowance(uint256 policyId) external view returns (uint256) {
        Policy storage p = _requirePolicy(policyId);
        return p.maxSpendPerDay - _effectiveSpent(p, block.timestamp);
    }

    // ------------------------------------------------------------------
    // Internals
    // ------------------------------------------------------------------

    function _requirePolicy(uint256 policyId) internal view returns (Policy storage p) {
        if (policyId == 0 || policyId > _nextPolicyId) revert PolicyNotFound(policyId);
        p = _policies[policyId];
    }

    function _effectiveSpent(Policy storage p, uint256 nowTs) internal view returns (uint256) {
        if (nowTs >= p.windowStart + _ONE_DAY) return 0;
        return p.spentInWindow;
    }

    function _payloadSelector(bytes memory payload) internal pure returns (bytes4 selector) {
        if (payload.length == 0) return bytes4(0);
        if (payload.length < 4) {
            // Short payloads can never match a real selector; returning a
            // sentinel forces SelectorMismatch at the caller.
            return bytes4(0xFFFFFFFF);
        }
        selector = bytes4(payload[0]) | (bytes4(payload[1]) >> 8) | (bytes4(payload[2]) >> 16) | (bytes4(payload[3]) >> 24);
    }

    function _isDangerousSelector(bytes4 selector) internal pure returns (bool) {
        return selector == _SELECTOR_APPROVE || selector == _SELECTOR_SET_APPROVAL_FOR_ALL
            || selector == _SELECTOR_INCREASE_ALLOWANCE || selector == _SELECTOR_DECREASE_ALLOWANCE;
    }
}
