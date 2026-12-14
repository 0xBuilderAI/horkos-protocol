// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PolicyRegistry} from "../src/PolicyRegistry.sol";
import {ERC20SpendModule} from "../src/modules/ERC20SpendModule.sol";
import {Test} from "forge-std/Test.sol";

contract MockERC20 {
    string public name = "Mock USD";
    uint8 public decimals = 6;
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "insufficient");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(balanceOf[from] >= amount, "insufficient");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract ERC20SpendModuleTest is Test {
    PolicyRegistry internal registry;
    ERC20SpendModule internal spendModule;
    MockERC20 internal token;

    uint256 internal ownerKey = 0xA11CE;
    uint256 internal agentKey = 0xB0B5EED;
    address internal owner;
    address internal agent;
    address internal recipient = address(0xCAFE);

    uint256 internal constant TOKEN_PER_TX = 100_000_000; // 100 tokens @ 6 dp
    uint256 internal constant TOKEN_PER_DAY = 150_000_000; // 150 tokens @ 6 dp

    function setUp() public {
        vm.warp(1_700_000_000);
        owner = vm.addr(ownerKey);
        agent = vm.addr(agentKey);
        vm.deal(owner, 100 ether);

        registry = new PolicyRegistry();
        token = new MockERC20();
        spendModule = new ERC20SpendModule(address(registry));

        // Core policy: generous native limits (these calls carry value == 0);
        // the MODULE is what actually caps the token amounts.
        address[] memory targets = new address[](1);
        targets[0] = address(token);
        vm.prank(owner);
        uint256 policyId = registry.createPolicy(agent, 10 ether, 10 ether, targets, block.timestamp + 30 days);
        assertEq(policyId, 1);

        vm.prank(owner);
        registry.deposit{value: 1 ether}(policyId);
        vm.prank(owner);
        registry.addPolicyModule(policyId, address(spendModule));
        vm.prank(owner);
        spendModule.configurePolicy(policyId, address(token), TOKEN_PER_TX, TOKEN_PER_DAY);

        // The registry itself holds the tokens it will be asked to transfer.
        token.mint(address(registry), 10_000_000_000);
    }

    function _transferIntent(uint256 amount, uint256 nonce)
        internal
        view
        returns (PolicyRegistry.Intent memory intent, bytes memory sig)
    {
        intent = PolicyRegistry.Intent({
            policyId: 1,
            targetContract: address(token),
            functionSelector: bytes4(0xa9059cbb), // transfer(address,uint256)
            calldataPayload: abi.encodeWithSignature("transfer(address,uint256)", recipient, amount),
            value: 0,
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

    function test_ValidTokenTransferExecutesAndRecordsSpend() public {
        (PolicyRegistry.Intent memory intent, bytes memory sig) = _transferIntent(60_000_000, 1);
        registry.verifyAndExecuteIntent(intent, sig);

        assertEq(token.balanceOf(recipient), 60_000_000);
        assertEq(spendModule.spentInCurrentWindow(1), 60_000_000);
    }

    function test_ModuleRejectsTransferAbovePerTxCap() public {
        (PolicyRegistry.Intent memory intent, bytes memory sig) = _transferIntent(TOKEN_PER_TX + 1, 1);
        // Core native-value cap passes (value == 0); the module must veto.
        vm.expectRevert(
            abi.encodeWithSelector(PolicyRegistry.ModuleRejected.selector, uint256(0), address(spendModule))
        );
        registry.verifyAndExecuteIntent(intent, sig);
        assertEq(token.balanceOf(recipient), 0);
    }

    function test_ModuleRejectsTransferAboveDailyCap() public {
        (PolicyRegistry.Intent memory i1, bytes memory s1) = _transferIntent(100_000_000, 1);
        registry.verifyAndExecuteIntent(i1, s1);

        // 100 done; another 100 would take the day to 200 > 150 cap.
        (PolicyRegistry.Intent memory i2, bytes memory s2) = _transferIntent(100_000_000, 2);
        vm.expectRevert(
            abi.encodeWithSelector(PolicyRegistry.ModuleRejected.selector, uint256(0), address(spendModule))
        );
        registry.verifyAndExecuteIntent(i2, s2);
        assertEq(spendModule.spentInCurrentWindow(1), 100_000_000);
    }

    function test_ConfigureIsOwnerOnlyAndOneShot() public {
        // New policy id 2 for a fresh configuration attempt by a stranger.
        address[] memory targets = new address[](1);
        targets[0] = address(token);
        vm.prank(owner);
        uint256 policyId2 = registry.createPolicy(agent, 1 ether, 1 ether, targets, block.timestamp + 30 days);

        address stranger = address(0xBAD);
        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(ERC20SpendModule.NotPolicyOwner.selector, policyId2, stranger)
        );
        spendModule.configurePolicy(policyId2, address(token), 1, 1);

        // Policy 1 is already configured: immutable, exactly like core limits.
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(ERC20SpendModule.AlreadyConfigured.selector, uint256(1)));
        spendModule.configurePolicy(1, address(token), 1, 1);
    }
}
