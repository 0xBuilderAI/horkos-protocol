// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PolicyRegistry} from "../src/PolicyRegistry.sol";
import {TimeWindowModule} from "../src/modules/TimeWindowModule.sol";
import {SlippageFloorModule} from "../src/modules/SlippageFloorModule.sol";
import {OraclePauseModule} from "../src/modules/OraclePauseModule.sol";
import {Test} from "forge-std/Test.sol";

/// @dev Settable Chainlink-style feed: round data can be rewritten at will
///      and latestRoundData() can be toggled to revert (fail-closed tests).
contract MockFeed {
    uint80 public roundId;
    int256 public answer;
    uint256 public startedAt;
    uint256 public updatedAt;
    uint80 public answeredInRound;
    bool public shouldRevert;

    function setRoundData(uint80 roundId_, int256 answer_, uint256 startedAt_, uint256 updatedAt_, uint80 answeredInRound_)
        external
    {
        roundId = roundId_;
        answer = answer_;
        startedAt = startedAt_;
        updatedAt = updatedAt_;
        answeredInRound = answeredInRound_;
    }

    function setRevert(bool revert_) external {
        shouldRevert = revert_;
    }

    function latestRoundData()
        external
        view
        returns (uint80 roundId_, int256 answer_, uint256 startedAt_, uint256 updatedAt_, uint80 answeredInRound_)
    {
        if (shouldRevert) revert("MockFeed: reverting");
        return (roundId, answer, startedAt, updatedAt, answeredInRound);
    }
}

/// @dev Accepts any call (fallback) and records it; registry integration target.
contract MockCallableTarget {
    uint256 public callCount;
    uint256 public totalValue;

    fallback() external payable {
        callCount += 1;
        totalValue += msg.value;
    }
}

contract StrategyModulesTest is Test {
    PolicyRegistry internal registry;
    TimeWindowModule internal timeModule;
    SlippageFloorModule internal slippageModule;
    OraclePauseModule internal oracleModule;
    MockFeed internal feed;
    MockCallableTarget internal mockTarget;

    uint256 internal ownerKey = 0xA11CE;
    uint256 internal agentKey = 0xB0B5EED;
    address internal owner;
    address internal agent;

    address internal constant TARGET_A = address(0xA001);
    address internal constant TARGET_B = address(0xB002);
    address internal constant ROUTER = address(0xC003);
    address internal constant STRANGER = address(0xBAD);

    bytes4 internal constant SWAP_TOKENS_SEL = bytes4(0x38ed1739);
    bytes4 internal constant SWAP_FEE_SEL = bytes4(0x5c11d795);
    bytes4 internal constant SWAP_ETH_IN_SEL = bytes4(0x7ff36ab5);
    bytes4 internal constant SWAP_ETH_OUT_SEL = bytes4(0x18cbafe5);
    bytes4 internal constant PING_SEL = bytes4(0x5c36b186); // ping()

    uint256 internal constant FLOOR = 90_000_000;
    uint256 internal constant MAX_STALENESS = 3600;
    int256 internal constant REF_PRICE = 100_000_000; // 100.0 @ 8dp
    uint256 internal constant MAX_DEVIATION_BPS = 100; // 1%

    function setUp() public {
        vm.warp(1_700_000_000);
        owner = vm.addr(ownerKey);
        agent = vm.addr(agentKey);
        vm.deal(owner, 100 ether);

        registry = new PolicyRegistry();
        timeModule = new TimeWindowModule(address(registry));
        slippageModule = new SlippageFloorModule(address(registry));
        oracleModule = new OraclePauseModule(address(registry));
        feed = new MockFeed();
        mockTarget = new MockCallableTarget();

        // Sensible default round: fresh at setUp time, complete, on-reference.
        feed.setRoundData(1, REF_PRICE, block.timestamp, block.timestamp, 1);
    }

    // ---------------------------------------------------------------- helpers

    function assertFalse(bool x) internal pure {
        assertTrue(!x);
    }

    function _newPolicy(address target_) internal returns (uint256 pid) {
        address[] memory targets = new address[](1);
        targets[0] = target_;
        vm.prank(owner);
        pid = registry.createPolicy(agent, 10 ether, 10 ether, targets, block.timestamp + 30 days);
    }

    function _timeValidate(uint256 pid, address target) internal view returns (bool) {
        return timeModule.validateIntentPre(pid, owner, agent, target, PING_SEL, 0, hex"");
    }

    function _oracleValidate(uint256 pid, address target) internal view returns (bool) {
        return oracleModule.validateIntentPre(pid, owner, agent, target, PING_SEL, 0, hex"");
    }

    function _slippageValidate(uint256 pid, address target, bytes4 selector, bytes memory payload)
        internal
        view
        returns (bool)
    {
        return slippageModule.validateIntentPre(pid, owner, agent, target, selector, 0, payload);
    }

    function _tokenInPayload(bytes4 selector, uint256 amountOutMin) internal pure returns (bytes memory) {
        // selector(4) + amountIn word @4 + amountOutMin word @36 = 68 bytes.
        return abi.encodePacked(selector, uint256(1_000_000), amountOutMin);
    }

    function _ethInPayload(uint256 amountOutMin) internal pure returns (bytes memory) {
        // selector(4) + amountOutMin word @4 = 36 bytes.
        return abi.encodePacked(SWAP_ETH_IN_SEL, amountOutMin);
    }

    function _truncate(bytes memory b, uint256 len) internal pure returns (bytes memory) {
        assembly {
            mstore(b, len)
        }
        return b;
    }

    function _signedIntent(
        uint256 pid,
        address target,
        bytes4 selector,
        bytes memory payload,
        uint256 value,
        uint256 nonce
    ) internal view returns (PolicyRegistry.Intent memory intent, bytes memory sig) {
        intent = PolicyRegistry.Intent({
            policyId: pid,
            targetContract: target,
            functionSelector: selector,
            calldataPayload: payload,
            value: value,
            timestamp: block.timestamp + 1 hours,
            nonce: nonce
        });
        bytes32 digest = keccak256(
            abi.encodePacked(
                "\x19\x01",
                registry.domainSeparator(),
                keccak256(
                    abi.encode(
                        registry.INTENT_TYPEHASH(),
                        intent.policyId,
                        intent.targetContract,
                        intent.functionSelector,
                        keccak256(intent.calldataPayload),
                        intent.value,
                        intent.timestamp,
                        intent.nonce
                    )
                )
            )
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(agentKey, digest);
        sig = abi.encodePacked(r, s, v);
    }

    function _expectModuleRejected(uint256 pid, address target, bytes4 selector, bytes memory payload, address module)
        internal
    {
        (PolicyRegistry.Intent memory intent, bytes memory sig) = _signedIntent(pid, target, selector, payload, 0, 77);
        vm.expectRevert(abi.encodeWithSelector(PolicyRegistry.ModuleRejected.selector, uint256(0), module));
        registry.verifyAndExecuteIntent(intent, sig);
    }

    // ------------------------------------------------------------- TimeWindow

    function test_TimeWindow_WindowEdgesInclusive() public {
        uint256 pid = _newPolicy(TARGET_A);
        uint256 start = block.timestamp + 100;
        uint256 end = block.timestamp + 200;
        vm.prank(owner);
        timeModule.configurePolicy(pid, TARGET_A, start, end);

        TimeWindowModule.TimeWindowPolicy memory tp = timeModule.getTimeWindowPolicy(pid);
        assertEq(tp.guardedTarget, TARGET_A);
        assertEq(tp.windowStart, start);
        assertEq(tp.windowEnd, end);
        assertTrue(tp.configured);

        vm.warp(start - 1);
        assertFalse(_timeValidate(pid, TARGET_A));
        vm.warp(start);
        assertTrue(_timeValidate(pid, TARGET_A));
        vm.warp(end);
        assertTrue(_timeValidate(pid, TARGET_A));
        vm.warp(end + 1);
        assertFalse(_timeValidate(pid, TARGET_A));
    }

    function test_TimeWindow_GuardedTargetPassThroughAndZeroMeansAll() public {
        uint256 pid = _newPolicy(TARGET_A);
        vm.prank(owner);
        timeModule.configurePolicy(pid, TARGET_A, block.timestamp + 100, block.timestamp + 200);
        // Outside the window, but the other target is not guarded.
        assertTrue(_timeValidate(pid, TARGET_B));
        assertFalse(_timeValidate(pid, TARGET_A));

        // guardedTarget == 0 guards every target.
        uint256 pid2 = _newPolicy(TARGET_A);
        vm.prank(owner);
        timeModule.configurePolicy(pid2, address(0), block.timestamp + 100, block.timestamp + 200);
        assertFalse(_timeValidate(pid2, TARGET_A));
        assertFalse(_timeValidate(pid2, TARGET_B));
        vm.warp(block.timestamp + 100);
        assertTrue(_timeValidate(pid2, TARGET_B));
    }

    function test_TimeWindow_UnconfiguredPassThrough() public {
        uint256 pid = _newPolicy(TARGET_A); // module never configured for pid
        assertTrue(_timeValidate(pid, TARGET_A));
        assertTrue(_timeValidate(pid, TARGET_B));
    }

    function test_TimeWindow_ConfigureOwnerOnlyOneShotAndValidWindow() public {
        uint256 pid = _newPolicy(TARGET_A);

        vm.prank(STRANGER);
        vm.expectRevert(abi.encodeWithSelector(TimeWindowModule.NotPolicyOwner.selector, pid, STRANGER));
        timeModule.configurePolicy(pid, TARGET_A, block.timestamp, block.timestamp + 1);

        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(TimeWindowModule.InvalidWindow.selector));
        timeModule.configurePolicy(pid, TARGET_A, block.timestamp + 10, block.timestamp + 10);

        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(TimeWindowModule.InvalidWindow.selector));
        timeModule.configurePolicy(pid, TARGET_A, block.timestamp + 10, block.timestamp + 9);

        vm.prank(owner);
        timeModule.configurePolicy(pid, TARGET_A, block.timestamp, block.timestamp + 1);

        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(TimeWindowModule.AlreadyConfigured.selector, pid));
        timeModule.configurePolicy(pid, TARGET_A, block.timestamp, block.timestamp + 2);
    }

    function test_TimeWindow_RegistryIntegration() public {
        uint256 pid = _newPolicy(address(mockTarget));
        vm.prank(owner);
        registry.deposit{value: 1 ether}(pid);
        vm.prank(owner);
        registry.addPolicyModule(pid, address(timeModule));
        vm.prank(owner);
        timeModule.configurePolicy(pid, address(mockTarget), block.timestamp, block.timestamp + 1 hours);

        bytes memory payload = abi.encodeWithSignature("ping()");
        (PolicyRegistry.Intent memory i1, bytes memory s1) =
            _signedIntent(pid, address(mockTarget), PING_SEL, payload, 0, 1);
        registry.verifyAndExecuteIntent(i1, s1);
        assertEq(mockTarget.callCount(), 1);

        vm.warp(block.timestamp + 1 hours + 1);
        _expectModuleRejected(pid, address(mockTarget), PING_SEL, payload, address(timeModule));
        assertEq(mockTarget.callCount(), 1);
    }

    // ---------------------------------------------------------- SlippageFloor

    function test_SlippageFloor_TokenInSelectorsEqualityPassesBelowFails() public {
        uint256 pid = _newPolicy(ROUTER);
        vm.prank(owner);
        slippageModule.configurePolicy(pid, ROUTER, FLOOR);

        SlippageFloorModule.SlippageFloorPolicy memory sp = slippageModule.getSlippageFloorPolicy(pid);
        assertEq(sp.router, ROUTER);
        assertEq(sp.floorAmountOutMin, FLOOR);
        assertTrue(sp.configured);

        bytes4[3] memory selectors = [SWAP_TOKENS_SEL, SWAP_FEE_SEL, SWAP_ETH_OUT_SEL];
        for (uint256 i = 0; i < selectors.length; i++) {
            bytes4 sel = selectors[i];
            assertTrue(_slippageValidate(pid, ROUTER, sel, _tokenInPayload(sel, FLOOR)), "floor equality must pass");
            assertTrue(_slippageValidate(pid, ROUTER, sel, _tokenInPayload(sel, FLOOR + 1)));
            assertFalse(_slippageValidate(pid, ROUTER, sel, _tokenInPayload(sel, FLOOR - 1)));
            assertFalse(_slippageValidate(pid, ROUTER, sel, _tokenInPayload(sel, 0)));
        }
    }

    function test_SlippageFloor_EthInSelectorEqualityPassesBelowFails() public {
        uint256 pid = _newPolicy(ROUTER);
        vm.prank(owner);
        slippageModule.configurePolicy(pid, ROUTER, FLOOR);

        assertTrue(_slippageValidate(pid, ROUTER, SWAP_ETH_IN_SEL, _ethInPayload(FLOOR)));
        assertTrue(_slippageValidate(pid, ROUTER, SWAP_ETH_IN_SEL, _ethInPayload(FLOOR + 1)));
        assertFalse(_slippageValidate(pid, ROUTER, SWAP_ETH_IN_SEL, _ethInPayload(FLOOR - 1)));
    }

    function test_SlippageFloor_FailsClosedOnRouterForOtherSelectorsAndMalformed() public {
        uint256 pid = _newPolicy(ROUTER);
        vm.prank(owner);
        slippageModule.configurePolicy(pid, ROUTER, FLOOR);

        // Unsupported selector on the router: fail closed even with a
        // floor-clearing word in the amountOutMin slot.
        bytes4 approveSel = bytes4(0x095ea7b3);
        assertFalse(_slippageValidate(pid, ROUTER, approveSel, _tokenInPayload(approveSel, FLOOR + 1)));
        assertFalse(_slippageValidate(pid, ROUTER, bytes4(0xdeadbeef), _tokenInPayload(bytes4(0xdeadbeef), FLOOR + 1)));

        // Malformed short calldata: token-in needs the full word2 (@36..68).
        assertFalse(
            _slippageValidate(pid, ROUTER, SWAP_TOKENS_SEL, _truncate(_tokenInPayload(SWAP_TOKENS_SEL, FLOOR + 1), 67))
        );
        assertFalse(_slippageValidate(pid, ROUTER, SWAP_TOKENS_SEL, _truncate(_tokenInPayload(SWAP_TOKENS_SEL, FLOOR + 1), 36)));
        // ETH-in needs the full word1 (@4..36).
        assertFalse(_slippageValidate(pid, ROUTER, SWAP_ETH_IN_SEL, _truncate(_ethInPayload(FLOOR + 1), 35)));
        // Empty calldata on the router.
        assertFalse(_slippageValidate(pid, ROUTER, SWAP_TOKENS_SEL, hex""));
    }

    function test_SlippageFloor_NonRouterPassThroughAndUnconfiguredPassThrough() public {
        uint256 pid = _newPolicy(ROUTER);
        vm.prank(owner);
        slippageModule.configurePolicy(pid, ROUTER, FLOOR);

        // Other targets are untouched, whatever the selector/payload.
        assertTrue(_slippageValidate(pid, TARGET_A, bytes4(0xdeadbeef), hex""));
        assertTrue(_slippageValidate(pid, TARGET_A, SWAP_TOKENS_SEL, _tokenInPayload(SWAP_TOKENS_SEL, 0)));

        // Unconfigured policy: pass-through even on the would-be router.
        uint256 pid2 = _newPolicy(ROUTER);
        assertTrue(_slippageValidate(pid2, ROUTER, bytes4(0xdeadbeef), hex""));
    }

    function test_SlippageFloor_ConfigureOwnerOnlyOneShotAndZeroRouter() public {
        uint256 pid = _newPolicy(ROUTER);

        vm.prank(STRANGER);
        vm.expectRevert(abi.encodeWithSelector(SlippageFloorModule.NotPolicyOwner.selector, pid, STRANGER));
        slippageModule.configurePolicy(pid, ROUTER, FLOOR);

        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(SlippageFloorModule.ZeroAddress.selector));
        slippageModule.configurePolicy(pid, address(0), FLOOR);

        vm.prank(owner);
        slippageModule.configurePolicy(pid, ROUTER, FLOOR);

        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(SlippageFloorModule.AlreadyConfigured.selector, pid));
        slippageModule.configurePolicy(pid, ROUTER, FLOOR);
    }

    function test_SlippageFloor_RegistryIntegration() public {
        uint256 pid = _newPolicy(address(mockTarget));
        vm.prank(owner);
        registry.deposit{value: 1 ether}(pid);
        vm.prank(owner);
        registry.addPolicyModule(pid, address(slippageModule));
        vm.prank(owner);
        slippageModule.configurePolicy(pid, address(mockTarget), FLOOR);

        bytes memory okPayload = _tokenInPayload(SWAP_TOKENS_SEL, FLOOR);
        (PolicyRegistry.Intent memory i1, bytes memory s1) =
            _signedIntent(pid, address(mockTarget), SWAP_TOKENS_SEL, okPayload, 0, 1);
        registry.verifyAndExecuteIntent(i1, s1);
        assertEq(mockTarget.callCount(), 1);

        _expectModuleRejected(pid, address(mockTarget), SWAP_TOKENS_SEL, _tokenInPayload(SWAP_TOKENS_SEL, FLOOR - 1), address(slippageModule));
        assertEq(mockTarget.callCount(), 1);
    }

    // ------------------------------------------------------------ OraclePause

    function _configureOracle(uint256 pid, address guarded, int256 refPrice, uint256 bps) internal {
        vm.prank(owner);
        oracleModule.configurePolicy(pid, guarded, address(feed), MAX_STALENESS, refPrice, bps);
    }

    function test_OraclePause_ValidRoundPassesAndGetter() public {
        uint256 pid = _newPolicy(TARGET_A);
        _configureOracle(pid, TARGET_A, REF_PRICE, MAX_DEVIATION_BPS);

        OraclePauseModule.OraclePausePolicy memory op = oracleModule.getOraclePausePolicy(pid);
        assertEq(op.guardedTarget, TARGET_A);
        assertEq(op.feed, address(feed));
        assertEq(op.maxStalenessSeconds, MAX_STALENESS);
        assertTrue(op.referencePrice == REF_PRICE);
        assertEq(op.maxDeviationBps, MAX_DEVIATION_BPS);
        assertTrue(op.configured);

        assertTrue(_oracleValidate(pid, TARGET_A));
    }

    function test_OraclePause_StalenessBoundary() public {
        uint256 pid = _newPolicy(TARGET_A);
        _configureOracle(pid, TARGET_A, 0, 0);
        uint256 nowTs = block.timestamp;

        // Exactly maxStaleness old: passes (fails only when strictly greater).
        feed.setRoundData(1, REF_PRICE, nowTs - MAX_STALENESS, nowTs - MAX_STALENESS, 1);
        assertTrue(_oracleValidate(pid, TARGET_A));

        // Stale by one second: fails closed.
        feed.setRoundData(1, REF_PRICE, nowTs - MAX_STALENESS - 1, nowTs - MAX_STALENESS - 1, 1);
        assertFalse(_oracleValidate(pid, TARGET_A));
    }

    function test_OraclePause_FailsClosedOnBadRounds() public {
        uint256 pid = _newPolicy(TARGET_A);
        _configureOracle(pid, TARGET_A, 0, 0);
        uint256 nowTs = block.timestamp;

        // updatedAt == 0 (never updated).
        feed.setRoundData(1, REF_PRICE, 0, 0, 1);
        assertFalse(_oracleValidate(pid, TARGET_A));

        // Incomplete round: answeredInRound < roundId.
        feed.setRoundData(5, REF_PRICE, nowTs, nowTs, 4);
        assertFalse(_oracleValidate(pid, TARGET_A));
        // answeredInRound == roundId is complete again.
        feed.setRoundData(5, REF_PRICE, nowTs, nowTs, 5);
        assertTrue(_oracleValidate(pid, TARGET_A));

        // answer <= 0.
        feed.setRoundData(5, 0, nowTs, nowTs, 5);
        assertFalse(_oracleValidate(pid, TARGET_A));
        feed.setRoundData(5, -1, nowTs, nowTs, 5);
        assertFalse(_oracleValidate(pid, TARGET_A));

        // updatedAt in the future is malformed: fail closed.
        feed.setRoundData(5, REF_PRICE, nowTs + 10, nowTs + 10, 5);
        assertFalse(_oracleValidate(pid, TARGET_A));
    }

    function test_OraclePause_FeedRevertFailsClosed() public {
        uint256 pid = _newPolicy(TARGET_A);
        _configureOracle(pid, TARGET_A, REF_PRICE, MAX_DEVIATION_BPS);

        feed.setRevert(true);
        assertFalse(_oracleValidate(pid, TARGET_A));

        feed.setRevert(false);
        assertTrue(_oracleValidate(pid, TARGET_A));
    }

    function test_OraclePause_DeviationBoundaryBothSides() public {
        uint256 pid = _newPolicy(TARGET_A);
        _configureOracle(pid, TARGET_A, REF_PRICE, MAX_DEVIATION_BPS);
        uint256 nowTs = block.timestamp;

        // Exactly +100bps (101.0 vs 100.0 reference): passes.
        feed.setRoundData(1, 101_000_000, nowTs, nowTs, 1);
        assertTrue(_oracleValidate(pid, TARGET_A));
        // One smallest unit over +100bps: fails.
        feed.setRoundData(1, 101_000_001, nowTs, nowTs, 1);
        assertFalse(_oracleValidate(pid, TARGET_A));
        // Exactly -100bps: passes.
        feed.setRoundData(1, 99_000_000, nowTs, nowTs, 1);
        assertTrue(_oracleValidate(pid, TARGET_A));
        // One unit under -100bps: fails.
        feed.setRoundData(1, 98_999_999, nowTs, nowTs, 1);
        assertFalse(_oracleValidate(pid, TARGET_A));
    }

    function test_OraclePause_ZeroReferenceDisablesDeviationButNotOtherChecks() public {
        uint256 pid = _newPolicy(TARGET_A);
        _configureOracle(pid, TARGET_A, 0, 1); // reference 0 => deviation check off
        uint256 nowTs = block.timestamp;

        // Wildly off any plausible reference, still passes.
        feed.setRoundData(1, 999_999_999_999, nowTs, nowTs, 1);
        assertTrue(_oracleValidate(pid, TARGET_A));

        // answer <= 0 still fails closed with deviation disabled.
        feed.setRoundData(1, 0, nowTs, nowTs, 1);
        assertFalse(_oracleValidate(pid, TARGET_A));
    }

    function test_OraclePause_GuardedTargetPassThroughAndZeroMeansAll() public {
        uint256 pid = _newPolicy(TARGET_A);
        _configureOracle(pid, TARGET_A, REF_PRICE, MAX_DEVIATION_BPS);

        // Feed is reverting, but TARGET_B is not guarded: short-circuit pass.
        feed.setRevert(true);
        assertTrue(_oracleValidate(pid, TARGET_B));
        assertFalse(_oracleValidate(pid, TARGET_A));
        feed.setRevert(false);

        // guardedTarget == 0 guards every target.
        uint256 pid2 = _newPolicy(TARGET_A);
        _configureOracle(pid2, address(0), 0, 0);
        feed.setRoundData(1, REF_PRICE, 0, 0, 1); // updatedAt == 0
        assertFalse(_oracleValidate(pid2, TARGET_B));
    }

    function test_OraclePause_UnconfiguredPassThrough() public {
        uint256 pid = _newPolicy(TARGET_A); // never configured on oracleModule
        feed.setRevert(true); // even a reverting feed cannot veto a foreign policy
        assertTrue(_oracleValidate(pid, TARGET_A));
    }

    function test_OraclePause_ConfigureOwnerOnlyOneShotAndZeroFeed() public {
        uint256 pid = _newPolicy(TARGET_A);

        vm.prank(STRANGER);
        vm.expectRevert(abi.encodeWithSelector(OraclePauseModule.NotPolicyOwner.selector, pid, STRANGER));
        oracleModule.configurePolicy(pid, TARGET_A, address(feed), MAX_STALENESS, REF_PRICE, MAX_DEVIATION_BPS);

        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(OraclePauseModule.ZeroAddress.selector));
        oracleModule.configurePolicy(pid, TARGET_A, address(0), MAX_STALENESS, REF_PRICE, MAX_DEVIATION_BPS);

        _configureOracle(pid, TARGET_A, REF_PRICE, MAX_DEVIATION_BPS);

        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(OraclePauseModule.AlreadyConfigured.selector, pid));
        oracleModule.configurePolicy(pid, TARGET_A, address(feed), MAX_STALENESS, REF_PRICE, MAX_DEVIATION_BPS);
    }

    function test_OraclePause_RegistryIntegrationFailClosedOnRevertingFeed() public {
        uint256 pid = _newPolicy(address(mockTarget));
        vm.prank(owner);
        registry.deposit{value: 1 ether}(pid);
        vm.prank(owner);
        registry.addPolicyModule(pid, address(oracleModule));
        _configureOracle(pid, address(mockTarget), REF_PRICE, MAX_DEVIATION_BPS);

        bytes memory payload = abi.encodeWithSignature("ping()");
        (PolicyRegistry.Intent memory i1, bytes memory s1) =
            _signedIntent(pid, address(mockTarget), PING_SEL, payload, 0, 1);
        registry.verifyAndExecuteIntent(i1, s1);
        assertEq(mockTarget.callCount(), 1);

        feed.setRevert(true);
        _expectModuleRejected(pid, address(mockTarget), PING_SEL, payload, address(oracleModule));
        assertEq(mockTarget.callCount(), 1);
    }
}
