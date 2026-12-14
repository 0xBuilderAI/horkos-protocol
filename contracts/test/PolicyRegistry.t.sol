// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PolicyRegistry} from "../src/PolicyRegistry.sol";
import {IPolicyModule} from "../src/interfaces/IPolicyModule.sol";
import {Test} from "forge-std/Test.sol";

/// @dev Minimal stand-in target. Records what the registry actually sent so
///      tests assert on the *executed call*, not just on "didn't revert".
contract MockTarget {
    uint256 public callCount;
    uint256 public lastArg;
    uint256 public lastValueReceived;

    function execute(uint256 x) external payable returns (uint256) {
        callCount++;
        lastArg = x;
        lastValueReceived = msg.value;
        return x * 2;
    }

    // Catch-all so e.g. an explicitly-allowlisted approve() lands somewhere.
    fallback() external payable {
        callCount++;
        lastValueReceived = msg.value;
    }

    receive() external payable {
        callCount++;
    }
}

/// @dev A veto-only module: rejects every intent (proves hooks can tighten).
contract RejectAllModule is IPolicyModule {
    function validateIntentPre(uint256, address, address, address, bytes4, uint256, bytes calldata)
        external
        pure
        override
        returns (bool)
    {
        return false;
    }

    function onIntentExecuted(uint256, address, bytes4, uint256, uint256) external pure override {}
}

contract PolicyRegistryTest is Test {
    PolicyRegistry internal registry;
    MockTarget internal allowedTarget;
    MockTarget internal strangerTarget;

    uint256 internal ownerKey = 0xA11CE;
    uint256 internal agentKey = 0xB0B5EED;
    address internal owner;
    address internal agent;

    uint256 internal constant PER_TX = 1 ether;
    uint256 internal constant PER_DAY = 1.5 ether;

    function setUp() public {
        vm.warp(1_700_000_000);
        owner = vm.addr(ownerKey);
        agent = vm.addr(agentKey);

        registry = new PolicyRegistry();
        allowedTarget = new MockTarget();
        strangerTarget = new MockTarget();

        vm.deal(address(this), 100 ether);
        vm.deal(owner, 100 ether);
    }

    // ---------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------

    function _createPolicy(uint256 expiry) internal returns (uint256 policyId) {
        address[] memory targets = new address[](1);
        targets[0] = address(allowedTarget);
        vm.prank(owner);
        policyId = registry.createPolicy(agent, PER_TX, PER_DAY, targets, expiry);
    }

    function _fund(uint256 policyId, uint256 amount) internal {
        vm.prank(owner);
        registry.deposit{value: amount}(policyId);
    }

    function _makeIntent(address target, uint256 value, uint256 nonce, uint256 deadline)
        internal
        view
        returns (PolicyRegistry.Intent memory intent, bytes memory signature)
    {
        intent = PolicyRegistry.Intent({
            policyId: 1,
            targetContract: target,
            functionSelector: bytes4(keccak256("execute(uint256)")),
            calldataPayload: abi.encodeWithSignature("execute(uint256)", uint256(123)),
            value: value,
            timestamp: deadline,
            nonce: nonce
        });
        signature = _sign(intent);
    }

    function _sign(PolicyRegistry.Intent memory intent) internal view returns (bytes memory) {
        bytes32 digest =
            keccak256(abi.encodePacked("\x19\x01", registry.domainSeparator(), _structHash(intent)));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(agentKey, digest);
        return abi.encodePacked(r, s, v);
    }

    function _structHash(PolicyRegistry.Intent memory intent) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256(
                    "Intent(uint256 policyId,address targetContract,bytes4 functionSelector,bytes32 calldataHash,uint256 value,uint256 timestamp,uint256 nonce)"
                ),
                intent.policyId,
                intent.targetContract,
                intent.functionSelector,
                keccak256(intent.calldataPayload),
                intent.value,
                intent.timestamp,
                intent.nonce
            )
        );
    }

    // ---------------------------------------------------------------
    // REQUIRED TEST 1: expired policy rejects
    // ---------------------------------------------------------------

    function test_ExpiredPolicyRejectsIntent() public {
        uint256 policyId = _createPolicy(block.timestamp + 1 days);
        _fund(policyId, 2 ether);

        (PolicyRegistry.Intent memory intent, bytes memory sig) =
            _makeIntent(address(allowedTarget), 0.5 ether, 1, block.timestamp + 10 days);

        vm.warp(block.timestamp + 2 days); // past policy expiry (intent deadline stillfuture)
        vm.expectRevert(
            abi.encodeWithSignature(
                "PolicyExpired(uint256,uint256,uint256)", policyId, intent.timestamp - 9 days, block.timestamp
            )
        );
        // NOTE: expiry stored is original deadline basis; assert via selector instead below if needed.
        registry.verifyAndExecuteIntent(intent, sig);
    }

    function test_ExpiredPolicyRejectsIntent_selectorOnly() public {
        uint256 policyId = _createPolicy(block.timestamp + 1 days);
        _fund(policyId, 2 ether);
        (PolicyRegistry.Intent memory intent, bytes memory sig) =
            _makeIntent(address(allowedTarget), 0.5 ether, 1, block.timestamp + 10 days);

        vm.warp(block.timestamp + 2 days);
        vm.expectRevert(
            abi.encodeWithSelector(PolicyRegistry.PolicyExpired.selector, policyId, uint256(1_700_086_400), block.timestamp)
        );
        registry.verifyAndExecuteIntent(intent, sig);
        assertEq(allowedTarget.callCount(), 0);
    }

    // ---------------------------------------------------------------
    // REQUIRED TEST 2: daily limit
    // ---------------------------------------------------------------

    function test_ExceedingDailyLimitIsRejected() public {
        uint256 policyId = _createPolicy(block.timestamp + 30 days);
        _fund(policyId, 10 ether);

        // Per-tx = 1 ether, per-day = 1.5 ether.
        (PolicyRegistry.Intent memory i1, bytes memory s1) =
            _makeIntent(address(allowedTarget), 1 ether, 1, block.timestamp + 1 hours);
        registry.verifyAndExecuteIntent(i1, s1);
        assertEq(allowedTarget.callCount(), 1);
        assertEq(registry.spentInCurrentWindow(policyId), 1 ether);

        // A second 1 ether would take the day to 2 ether > 1.5 ether.
        (PolicyRegistry.Intent memory i2, bytes memory s2) =
            _makeIntent(address(allowedTarget), 1 ether, 2, block.timestamp + 1 hours);
        vm.expectRevert(
            abi.encodeWithSelector(PolicyRegistry.ExceedsDailyLimit.selector, 1 ether, 1 ether, PER_DAY)
        );
        registry.verifyAndExecuteIntent(i2, s2);
        assertEq(allowedTarget.callCount(), 1, "rejected intent must not reach target");
    }

    function test_NewWindowAfter24hAllowsSpendAgain() public {
        uint256 policyId = _createPolicy(block.timestamp + 30 days);
        _fund(policyId, 10 ether);

        (PolicyRegistry.Intent memory i1, bytes memory s1) =
            _makeIntent(address(allowedTarget), 1 ether, 1, block.timestamp + 7 days);
        registry.verifyAndExecuteIntent(i1, s1);

        vm.warp(block.timestamp + 24 hours + 1); // new rolling window
        assertEq(registry.spentInCurrentWindow(policyId), 0);

        (PolicyRegistry.Intent memory i2, bytes memory s2) =
            _makeIntent(address(allowedTarget), 1 ether, 2, block.timestamp + 1 hours);
        registry.verifyAndExecuteIntent(i2, s2);
        assertEq(allowedTarget.callCount(), 2);
    }

    // ---------------------------------------------------------------
    // REQUIRED TEST 3: unapproved target
    // ---------------------------------------------------------------

    function test_UnapprovedTargetIsRejected() public {
        uint256 policyId = _createPolicy(block.timestamp + 30 days);
        _fund(policyId, 2 ether);

        (PolicyRegistry.Intent memory intent, bytes memory sig) =
            _makeIntent(address(strangerTarget), 0.5 ether, 1, block.timestamp + 1 hours);

        vm.expectRevert(
            abi.encodeWithSelector(PolicyRegistry.TargetNotAllowed.selector, policyId, address(strangerTarget))
        );
        registry.verifyAndExecuteIntent(intent, sig);
        assertEq(strangerTarget.callCount(), 0);
    }

    // ---------------------------------------------------------------
    // Happy path + replay + signer binding (the rest of the threat model)
    // ---------------------------------------------------------------

    function test_ValidIntentExecutesExactlyOnce() public {
        uint256 policyId = _createPolicy(block.timestamp + 30 days);
        _fund(policyId, 2 ether);

        (PolicyRegistry.Intent memory intent, bytes memory sig) =
            _makeIntent(address(allowedTarget), 0.4 ether, 42, block.timestamp + 1 hours);

        bytes memory ret = registry.verifyAndExecuteIntent(intent, sig);
        assertEq(allowedTarget.callCount(), 1);
        assertEq(allowedTarget.lastArg(), 123);
        assertEq(allowedTarget.lastValueReceived(), 0.4 ether);
        assertEq(address(allowedTarget).balance, 0.4 ether);
        assertEq(registry.policyBalance(policyId), 1.6 ether);
        assertEq(ret.length, 32);

        // Replay: same nonce, even with a fresh valid signature over it.
        vm.expectRevert(abi.encodeWithSelector(PolicyRegistry.NonceAlreadyUsed.selector, policyId, uint256(42)));
        registry.verifyAndExecuteIntent(intent, sig);
    }

    function test_WrongSignerIsRejected() public {
        uint256 policyId = _createPolicy(block.timestamp + 30 days);
        _fund(policyId, 2 ether);

        (PolicyRegistry.Intent memory intent,) =
            _makeIntent(address(allowedTarget), 0.4 ether, 7, block.timestamp + 1 hours);
        // Sign with the OWNER key instead of the agent session key.
        bytes32 digest =
            keccak256(abi.encodePacked("\x19\x01", registry.domainSeparator(), _structHash(intent)));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ownerKey, digest);
        bytes memory badSig = abi.encodePacked(r, s, v);

        vm.expectRevert(
            abi.encodeWithSelector(PolicyRegistry.InvalidSignatureSigner.selector, owner, agent)
        );
        registry.verifyAndExecuteIntent(intent, badSig);
    }

    function test_ExceedingPerTxLimitIsRejected() public {
        uint256 policyId = _createPolicy(block.timestamp + 30 days);
        _fund(policyId, 10 ether);

        (PolicyRegistry.Intent memory intent, bytes memory sig) =
            _makeIntent(address(allowedTarget), PER_TX + 1, 1, block.timestamp + 1 hours);
        vm.expectRevert(
            abi.encodeWithSelector(PolicyRegistry.ExceedsMaxPerTx.selector, PER_TX + 1, PER_TX)
        );
        registry.verifyAndExecuteIntent(intent, sig);
    }

    function test_ApproveSelectorBlockedUnlessOwnerOptedIn() public {
        uint256 policyId = _createPolicy(block.timestamp + 30 days);
        _fund(policyId, 1 ether);

        PolicyRegistry.Intent memory intent = PolicyRegistry.Intent({
            policyId: policyId,
            targetContract: address(allowedTarget),
            functionSelector: bytes4(0x095ea7b3), // approve(address,uint256)
            calldataPayload: abi.encodeWithSignature("approve(address,uint256)", address(0xBAD), uint256(type(uint256).max)),
            value: 0,
            timestamp: block.timestamp + 1 hours,
            nonce: 99
        });
        bytes memory sig = _sign(intent);

        // value == 0 sails under every spend limit — this is why the
        // denylist exists. It must be stopped before the target is called.
        vm.expectRevert(
            abi.encodeWithSelector(PolicyRegistry.DangerousSelector.selector, bytes4(0x095ea7b3))
        );
        registry.verifyAndExecuteIntent(intent, sig);

        // Owner explicitly enables a selector allowlist and lists approve:
        // an informed, auditable opt-in, scoped to this policy+target.
        vm.startPrank(owner);
        registry.setSelectorRestrictionsEnabled(policyId, address(allowedTarget), true);
        registry.setSelectorAllowed(policyId, address(allowedTarget), bytes4(0x095ea7b3), true);
        vm.stopPrank();

        registry.verifyAndExecuteIntent(intent, sig);
        assertEq(allowedTarget.callCount(), 1);
    }

    function test_PolicyModuleCanVeto() public {
        uint256 policyId = _createPolicy(block.timestamp + 30 days);
        _fund(policyId, 1 ether);

        RejectAllModule mod = new RejectAllModule();
        vm.prank(owner);
        registry.addPolicyModule(policyId, address(mod));

        (PolicyRegistry.Intent memory intent, bytes memory sig) =
            _makeIntent(address(allowedTarget), 0.1 ether, 1, block.timestamp + 1 hours);
        vm.expectRevert(
            abi.encodeWithSelector(PolicyRegistry.ModuleRejected.selector, uint256(0), address(mod))
        );
        registry.verifyAndExecuteIntent(intent, sig);
        assertEq(allowedTarget.callCount(), 0);
    }
}
