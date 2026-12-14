// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PolicyRegistry} from "../src/PolicyRegistry.sol";
import {SwapGuardModule} from "../src/modules/SwapGuardModule.sol";
import {Test} from "forge-std/Test.sol";

interface IMockERC20 {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/// @dev Allowance-enforcing ERC-20 (approve/allowance/transferFrom), unlike the
///      Phase-2 MockERC20 whose transferFrom ignored allowances.
contract MockERC20 {
    string public name;
    uint8 public decimals;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    event Approval(address indexed owner, address indexed spender, uint256 value);

    constructor(string memory name_, uint8 decimals_) {
        name = name_;
        decimals = decimals_;
    }

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "insufficient balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        require(allowed >= amount, "insufficient allowance");
        if (allowed != type(uint256).max) allowance[from][msg.sender] = allowed - amount;
        require(balanceOf[from] >= amount, "insufficient balance");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

/// @dev Allowance-enforcing mock Uniswap-V2-style router (spec D2): pulls the
///      input token via transferFrom (reverts without a real allowance from
///      the caller, i.e. the registry) and sends `amountOutMin` of the output
///      asset to `to`. For ETH-out it sends native ETH instead.
contract MockRouter {
    function swapExactTokensForTokens(
        uint256 amountIn,
        uint256 amountOutMin,
        address[] calldata path,
        address to,
        uint256
    ) external returns (uint256[] memory amounts) {
        _pull(path, amountIn);
        _sendOut(path[path.length - 1], to, amountOutMin);
        amounts = new uint256[](path.length);
    }

    function swapExactTokensForTokensSupportingFeeOnTransferTokens(
        uint256 amountIn,
        uint256 amountOutMin,
        address[] calldata path,
        address to,
        uint256
    ) external {
        _pull(path, amountIn);
        _sendOut(path[path.length - 1], to, amountOutMin);
    }

    function swapExactETHForTokens(uint256 amountOutMin, address[] calldata path, address to, uint256)
        external
        payable
        returns (uint256[] memory amounts)
    {
        _sendOut(path[path.length - 1], to, amountOutMin);
        amounts = new uint256[](path.length);
    }

    function swapExactTokensForETH(uint256 amountIn, uint256 amountOutMin, address[] calldata path, address to, uint256)
        external
        returns (uint256[] memory amounts)
    {
        _pull(path, amountIn);
        (bool ok,) = to.call{value: amountOutMin}("");
        require(ok, "ETH send failed");
        amounts = new uint256[](path.length);
    }

    function _pull(address[] calldata path, uint256 amountIn) internal {
        bool ok = IMockERC20(path[0]).transferFrom(msg.sender, address(this), amountIn);
        require(ok, "transferFrom failed");
    }

    function _sendOut(address tokenOut, address to, uint256 amount) internal {
        bool ok = IMockERC20(tokenOut).transfer(to, amount);
        require(ok, "output transfer failed");
    }
}

contract SwapGuardModuleTest is Test {
    PolicyRegistry internal registry;
    SwapGuardModule internal swapGuard;
    MockERC20 internal tokenIn; // 6 dp "USDC-like"
    MockERC20 internal tokenOut; // 6 dp output asset
    MockERC20 internal rogueToken; // never allowlisted
    MockERC20 internal weth; // 18 dp canonical wrapped-native stand-in
    MockRouter internal router;

    uint256 internal ownerKey = 0xA11CE;
    uint256 internal agentKey = 0xB0B5EED;
    address internal owner;
    address internal agent;

    uint256 internal constant PER_TX = 100_000_000; // 100.0 tokenIn @ 6dp
    uint256 internal constant PER_DAY = 150_000_000; // 150.0 tokenIn @ 6dp
    bytes4 internal constant APPROVE_SEL = bytes4(0x095ea7b3);
    bytes4 internal constant SWAP_TOKENS_SEL = bytes4(0x38ed1739);
    bytes4 internal constant SWAP_FEE_SEL = bytes4(0x5c11d795);
    bytes4 internal constant SWAP_ETH_IN_SEL = bytes4(0x7ff36ab5);
    bytes4 internal constant SWAP_ETH_OUT_SEL = bytes4(0x18cbafe5);

    function setUp() public {
        vm.warp(1_700_000_000);
        owner = vm.addr(ownerKey);
        agent = vm.addr(agentKey);
        vm.deal(owner, 100 ether);

        registry = new PolicyRegistry();
        swapGuard = new SwapGuardModule(address(registry));
        tokenIn = new MockERC20("Mock USD", 6);
        tokenOut = new MockERC20("Mock OUT", 6);
        rogueToken = new MockERC20("Rogue", 6);
        weth = new MockERC20("Mock WETH", 18);
        router = new MockRouter();
        vm.deal(address(router), 100 ether); // ETH-out payout float

        // D2 recipe, part 1: policy targets include token + router.
        address[] memory targets = new address[](2);
        targets[0] = address(tokenIn);
        targets[1] = address(router);
        vm.prank(owner);
        uint256 policyId = registry.createPolicy(agent, 10 ether, 10 ether, targets, block.timestamp + 30 days);
        assertEq(policyId, 1);

        vm.prank(owner);
        registry.deposit{value: 10 ether}(policyId);
        vm.prank(owner);
        registry.addPolicyModule(policyId, address(swapGuard));
        vm.prank(owner);
        swapGuard.configurePolicy(
            policyId,
            address(router),
            address(tokenIn),
            PER_TX,
            PER_DAY,
            true,
            /* outputAllowlistEnabled */
            address(weth)
        );
        // Owner-maintained output allowlist (mutable by design).
        vm.prank(owner);
        swapGuard.setAllowedOutput(policyId, address(tokenOut), true);
        vm.prank(owner);
        swapGuard.setAllowedOutput(policyId, address(weth), true);

        // D2 recipe, part 2: owner enables token selector restrictions and
        // opts `approve` in for tokenIn, so the (agent-signed) approve intent
        // below is possible. NOTE: no ERC20SpendModule is attached — it would
        // veto `approve` on this token (spec §5.2/D2).
        vm.prank(owner);
        registry.setSelectorRestrictionsEnabled(policyId, address(tokenIn), true);
        vm.prank(owner);
        registry.setSelectorAllowed(policyId, address(tokenIn), APPROVE_SEL, true);

        // D2 recipe, part 3: fund the registry with tokenIn. (The one-time
        // approve intent itself is executed per-test via _approveRouter.)
        tokenIn.mint(address(registry), 10_000_000_000);
        tokenOut.mint(address(router), 10_000_000_000);
        rogueToken.mint(address(router), 10_000_000_000);
    }

    // ---------------------------------------------------------------- helpers

    function _signedIntent(
        address target,
        bytes4 selector,
        bytes memory payload,
        uint256 value,
        uint256 nonce,
        uint256 policyId
    ) internal view returns (PolicyRegistry.Intent memory intent, bytes memory sig) {
        intent = PolicyRegistry.Intent({
            policyId: policyId,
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

    function _exec(
        uint256 policyId,
        address target,
        bytes4 selector,
        bytes memory payload,
        uint256 value,
        uint256 nonce
    ) internal returns (bytes memory) {
        (PolicyRegistry.Intent memory intent, bytes memory sig) =
            _signedIntent(target, selector, payload, value, nonce, policyId);
        return registry.verifyAndExecuteIntent(intent, sig);
    }

    function _expectModuleRejected(
        uint256 policyId,
        address target,
        bytes4 selector,
        bytes memory payload,
        uint256 value,
        uint256 nonce
    ) internal {
        (PolicyRegistry.Intent memory intent, bytes memory sig) =
            _signedIntent(target, selector, payload, value, nonce, policyId);
        vm.expectRevert(abi.encodeWithSelector(PolicyRegistry.ModuleRejected.selector, uint256(0), address(swapGuard)));
        registry.verifyAndExecuteIntent(intent, sig);
    }

    /// @dev D2 recipe, part 4: agent-signed approve intent giving the router a
    ///      real allowance from the registry over tokenIn.
    function _approveRouter(uint256 amount, uint256 nonce) internal {
        bytes memory payload = abi.encodeWithSignature("approve(address,uint256)", address(router), amount);
        _exec(1, address(tokenIn), APPROVE_SEL, payload, 0, nonce);
    }

    function _path2(address a, address b) internal pure returns (address[] memory p) {
        p = new address[](2);
        p[0] = a;
        p[1] = b;
    }

    function _swapTokensPayload(
        bytes4 selector,
        uint256 amountIn,
        uint256 amountOutMin,
        address[] memory path,
        address to
    ) internal view returns (bytes memory) {
        string memory sig = selector == SWAP_FEE_SEL
            ? "swapExactTokensForTokensSupportingFeeOnTransferTokens(uint256,uint256,address[],address,uint256)"
            : "swapExactTokensForTokens(uint256,uint256,address[],address,uint256)";
        return abi.encodeWithSignature(sig, amountIn, amountOutMin, path, to, block.timestamp + 1 hours);
    }

    function _swapTokens(uint256 amountIn, uint256 amountOutMin, address[] memory path, address to, uint256 nonce)
        internal
    {
        _exec(
            1,
            address(router),
            SWAP_TOKENS_SEL,
            _swapTokensPayload(SWAP_TOKENS_SEL, amountIn, amountOutMin, path, to),
            0,
            nonce
        );
    }

    /// @dev ETH-in policy: tokenIn := WETH, caps in wei (WETH smallest units).
    function _createEthInPolicy() internal returns (uint256 pid) {
        address[] memory targets = new address[](1);
        targets[0] = address(router);
        vm.prank(owner);
        pid = registry.createPolicy(agent, 10 ether, 10 ether, targets, block.timestamp + 30 days);
        vm.prank(owner);
        registry.deposit{value: 5 ether}(pid);
        vm.prank(owner);
        registry.addPolicyModule(pid, address(swapGuard));
        vm.prank(owner);
        swapGuard.configurePolicy(pid, address(router), address(weth), 1 ether, 2 ether, true, address(weth));
        vm.prank(owner);
        swapGuard.setAllowedOutput(pid, address(tokenOut), true);
    }

    // ------------------------------------------------------------------- tests

    function test_ValidSwapViaD2RecipeRecordsSpendAndPaysOwner() public {
        // Approve (cap <= per-tx cap, per D2) via agent-signed restricted intent.
        _approveRouter(PER_TX, 1);
        assertEq(tokenIn.allowance(address(registry), address(router)), PER_TX);

        uint256 registryInBefore = tokenIn.balanceOf(address(registry));
        _swapTokens(60_000_000, 55_000_000, _path2(address(tokenIn), address(tokenOut)), owner, 2);

        // Router pulled via transferFrom (allowance consumed) and paid `to`.
        assertEq(tokenIn.balanceOf(address(registry)), registryInBefore - 60_000_000);
        assertEq(tokenIn.balanceOf(address(router)), 60_000_000);
        assertEq(tokenIn.allowance(address(registry), address(router)), PER_TX - 60_000_000);
        assertEq(tokenOut.balanceOf(owner), 55_000_000);
        assertEq(swapGuard.spentInCurrentWindow(1), 60_000_000);
    }

    function test_SwapWithoutAllowanceRevertsAtRouter() public {
        // No approve intent: module pre-hook passes, router's transferFrom reverts.
        bytes memory payload = _swapTokensPayload(
            SWAP_TOKENS_SEL, 10_000_000, 9_000_000, _path2(address(tokenIn), address(tokenOut)), owner
        );
        (PolicyRegistry.Intent memory intent, bytes memory sig) =
            _signedIntent(address(router), SWAP_TOKENS_SEL, payload, 0, 1, 1);
        vm.expectRevert(abi.encodeWithSignature("Error(string)", "insufficient allowance"));
        registry.verifyAndExecuteIntent(intent, sig);
        assertEq(swapGuard.spentInCurrentWindow(1), 0);
        assertEq(tokenOut.balanceOf(owner), 0);
    }

    function test_ValidFeeOnTransferSwapRecordsSpend() public {
        _approveRouter(PER_TX, 1);
        bytes memory payload = _swapTokensPayload(
            SWAP_FEE_SEL, 25_000_000, 20_000_000, _path2(address(tokenIn), address(tokenOut)), owner
        );
        _exec(1, address(router), SWAP_FEE_SEL, payload, 0, 2);
        assertEq(tokenOut.balanceOf(owner), 20_000_000);
        assertEq(swapGuard.spentInCurrentWindow(1), 25_000_000);
    }

    function test_ModuleRejectsSwapAbovePerTxCap() public {
        _approveRouter(PER_TX, 1);
        _expectModuleRejected(
            1,
            address(router),
            SWAP_TOKENS_SEL,
            _swapTokensPayload(SWAP_TOKENS_SEL, PER_TX + 1, 1, _path2(address(tokenIn), address(tokenOut)), owner),
            0,
            2
        );
        assertEq(swapGuard.spentInCurrentWindow(1), 0);
        assertEq(tokenOut.balanceOf(owner), 0);
    }

    function test_ModuleRejectsSwapAboveDailyCap() public {
        _approveRouter(PER_TX, 1);
        _swapTokens(100_000_000, 90_000_000, _path2(address(tokenIn), address(tokenOut)), owner, 2);
        // 100 spent; another 100 takes the day to 200 > 150 cap.
        _expectModuleRejected(
            1,
            address(router),
            SWAP_TOKENS_SEL,
            _swapTokensPayload(
                SWAP_TOKENS_SEL, 100_000_000, 90_000_000, _path2(address(tokenIn), address(tokenOut)), owner
            ),
            0,
            3
        );
        assertEq(swapGuard.spentInCurrentWindow(1), 100_000_000);
    }

    function test_ModuleRejectsSwapWhoseRecipientIsNotOwner() public {
        _approveRouter(PER_TX, 1);
        // Compromised agent sweeping proceeds to itself.
        _expectModuleRejected(
            1,
            address(router),
            SWAP_TOKENS_SEL,
            _swapTokensPayload(
                SWAP_TOKENS_SEL, 10_000_000, 9_000_000, _path2(address(tokenIn), address(tokenOut)), agent
            ),
            0,
            2
        );
        assertEq(tokenOut.balanceOf(agent), 0);
    }

    function test_ModuleRejectsSwapWithWrongFirstPathToken() public {
        _approveRouter(PER_TX, 1);
        _expectModuleRejected(
            1,
            address(router),
            SWAP_TOKENS_SEL,
            _swapTokensPayload(
                SWAP_TOKENS_SEL, 10_000_000, 9_000_000, _path2(address(tokenOut), address(tokenIn)), owner
            ),
            0,
            2
        );
    }

    function test_ModuleRejectsSwapToNonAllowlistedOutput() public {
        _approveRouter(PER_TX, 1);
        _expectModuleRejected(
            1,
            address(router),
            SWAP_TOKENS_SEL,
            _swapTokensPayload(
                SWAP_TOKENS_SEL, 10_000_000, 9_000_000, _path2(address(tokenIn), address(rogueToken)), owner
            ),
            0,
            2
        );
        assertEq(tokenOut.balanceOf(owner), 0);
    }

    function test_ModuleRejectsUnsupportedSelectorOnRouter() public {
        bytes memory payload = abi.encodeWithSignature("ping()");
        bytes4 sel = bytes4(keccak256("ping()"));
        _expectModuleRejected(1, address(router), sel, payload, 0, 1);
    }

    function test_ModuleRejectsMalformedShortSwapCalldata() public {
        // Selector + amountIn + amountOutMin only: pathOffset/to words missing.
        bytes memory payload = abi.encodeWithSelector(SWAP_TOKENS_SEL, uint256(10_000_000), uint256(9_000_000));
        _expectModuleRejected(1, address(router), SWAP_TOKENS_SEL, payload, 0, 1);
    }

    function test_ModuleRejectsSwapWithOutOfBoundsPathOffset() public {
        bytes memory payload = abi.encodeWithSelector(
            SWAP_TOKENS_SEL, uint256(10_000_000), uint256(9_000_000), uint256(100_000), owner, block.timestamp + 1 hours
        );
        _expectModuleRejected(1, address(router), SWAP_TOKENS_SEL, payload, 0, 1);
    }

    function test_ModuleRejectsZeroAmountOutMin() public {
        _approveRouter(PER_TX, 1);
        _expectModuleRejected(
            1,
            address(router),
            SWAP_TOKENS_SEL,
            _swapTokensPayload(SWAP_TOKENS_SEL, 10_000_000, 0, _path2(address(tokenIn), address(tokenOut)), owner),
            0,
            2
        );
    }

    function test_ModuleRejectsAttachedValueOnTokenInSwap() public {
        _approveRouter(PER_TX, 1);
        _expectModuleRejected(
            1,
            address(router),
            SWAP_TOKENS_SEL,
            _swapTokensPayload(
                SWAP_TOKENS_SEL, 10_000_000, 9_000_000, _path2(address(tokenIn), address(tokenOut)), owner
            ),
            0.1 ether,
            2
        );
    }

    function test_ValidEthInSwapRecordsSpend() public {
        uint256 pid = _createEthInPolicy();
        bytes memory payload = abi.encodeWithSignature(
            "swapExactETHForTokens(uint256,address[],address,uint256)",
            uint256(200_000_000),
            _path2(address(weth), address(tokenOut)),
            owner,
            block.timestamp + 1 hours
        );
        _exec(pid, address(router), SWAP_ETH_IN_SEL, payload, 0.4 ether, 1);
        assertEq(tokenOut.balanceOf(owner), 200_000_000);
        assertEq(swapGuard.spentInCurrentWindow(pid), 0.4 ether);
    }

    function test_ModuleRejectsEthInSwapWithZeroValue() public {
        uint256 pid = _createEthInPolicy();
        bytes memory payload = abi.encodeWithSignature(
            "swapExactETHForTokens(uint256,address[],address,uint256)",
            uint256(200_000_000),
            _path2(address(weth), address(tokenOut)),
            owner,
            block.timestamp + 1 hours
        );
        _expectModuleRejected(pid, address(router), SWAP_ETH_IN_SEL, payload, 0, 1);
        assertEq(swapGuard.spentInCurrentWindow(pid), 0);
    }

    function test_ValidTokensForEthSwapRecordsSpendAndPaysOwnerEth() public {
        _approveRouter(PER_TX, 1);
        uint256 ownerEthBefore = owner.balance;
        bytes memory payload = abi.encodeWithSignature(
            "swapExactTokensForETH(uint256,uint256,address[],address,uint256)",
            uint256(50_000_000),
            uint256(0.01 ether),
            _path2(address(tokenIn), address(weth)),
            owner,
            block.timestamp + 1 hours
        );
        _exec(1, address(router), SWAP_ETH_OUT_SEL, payload, 0, 2);
        assertEq(owner.balance, ownerEthBefore + 0.01 ether);
        assertEq(swapGuard.spentInCurrentWindow(1), 50_000_000);
    }

    function test_ModuleRejectsTokensForEthWhenLastPathElementIsNotWeth() public {
        _approveRouter(PER_TX, 1);
        bytes memory payload = abi.encodeWithSignature(
            "swapExactTokensForETH(uint256,uint256,address[],address,uint256)",
            uint256(50_000_000),
            uint256(0.01 ether),
            _path2(address(tokenIn), address(tokenOut)), // last != weth
            owner,
            block.timestamp + 1 hours
        );
        _expectModuleRejected(1, address(router), SWAP_ETH_OUT_SEL, payload, 0, 2);
    }

    function test_ConfigureIsOwnerOnlyOneShotAndValidatesInputs() public {
        address[] memory targets = new address[](1);
        targets[0] = address(router);
        vm.prank(owner);
        uint256 pid2 = registry.createPolicy(agent, 1 ether, 1 ether, targets, block.timestamp + 30 days);

        address stranger = address(0xBAD);
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(SwapGuardModule.NotPolicyOwner.selector, pid2, stranger));
        swapGuard.configurePolicy(pid2, address(router), address(tokenIn), 1, 1, false, address(weth));

        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(SwapGuardModule.ZeroAddress.selector));
        swapGuard.configurePolicy(pid2, address(0), address(tokenIn), 1, 1, false, address(weth));

        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(SwapGuardModule.ZeroAddress.selector));
        swapGuard.configurePolicy(pid2, address(router), address(tokenIn), 1, 1, false, address(0));

        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(SwapGuardModule.InvalidLimits.selector));
        swapGuard.configurePolicy(pid2, address(router), address(tokenIn), 100, 99, false, address(weth));

        vm.prank(owner);
        swapGuard.configurePolicy(pid2, address(router), address(tokenIn), 1, 1, false, address(weth));

        // One-shot immutability, exactly like core limits.
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(SwapGuardModule.AlreadyConfigured.selector, pid2));
        swapGuard.configurePolicy(pid2, address(router), address(tokenIn), 1, 1, false, address(weth));
    }

    function test_SetAllowedOutputIsOwnerOnlyAndRequiresConfigured() public {
        address stranger = address(0xBAD);
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(SwapGuardModule.NotPolicyOwner.selector, uint256(1), stranger));
        swapGuard.setAllowedOutput(1, address(rogueToken), true);

        address[] memory targets = new address[](1);
        targets[0] = address(router);
        vm.prank(owner);
        uint256 pid2 = registry.createPolicy(agent, 1 ether, 1 ether, targets, block.timestamp + 30 days);
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(SwapGuardModule.NotConfigured.selector, pid2));
        swapGuard.setAllowedOutput(pid2, address(tokenOut), true);

        vm.prank(owner);
        swapGuard.setAllowedOutput(1, address(rogueToken), true);
        assertTrue(swapGuard.isAllowedOutput(1, address(rogueToken)));
        vm.prank(owner);
        swapGuard.setAllowedOutput(1, address(rogueToken), false);
        assertTrue(!swapGuard.isAllowedOutput(1, address(rogueToken)));
    }

    function test_ApproveBlockedByCoreWhenSelectorRestrictionsNotEnabled() public {
        // D2 necessity proof: without the owner's selector-restriction opt-in
        // on tokenIn, the core denylist blocks `approve` before any module.
        address[] memory targets = new address[](1);
        targets[0] = address(tokenIn);
        vm.prank(owner);
        uint256 pid2 = registry.createPolicy(agent, 1 ether, 1 ether, targets, block.timestamp + 30 days);
        bytes memory payload = abi.encodeWithSignature("approve(address,uint256)", address(router), PER_TX);
        (PolicyRegistry.Intent memory intent, bytes memory sig) =
            _signedIntent(address(tokenIn), APPROVE_SEL, payload, 0, 1, pid2);
        vm.expectRevert(abi.encodeWithSelector(PolicyRegistry.DangerousSelector.selector, APPROVE_SEL));
        registry.verifyAndExecuteIntent(intent, sig);
    }

    function test_WindowResetsAfterOneDay() public {
        _approveRouter(PER_TX, 1);
        _swapTokens(40_000_000, 30_000_000, _path2(address(tokenIn), address(tokenOut)), owner, 2);
        assertEq(swapGuard.spentInCurrentWindow(1), 40_000_000);

        vm.warp(block.timestamp + 1 days + 1);
        assertEq(swapGuard.spentInCurrentWindow(1), 0);

        _swapTokens(40_000_000, 30_000_000, _path2(address(tokenIn), address(tokenOut)), owner, 3);
        // New window: 40, not 80.
        assertEq(swapGuard.spentInCurrentWindow(1), 40_000_000);
    }
}
