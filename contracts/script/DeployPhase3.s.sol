// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PolicyRegistry} from "../src/PolicyRegistry.sol";
import {ComplianceAnchor} from "../src/ComplianceAnchor.sol";
import {ERC20SpendModule} from "../src/modules/ERC20SpendModule.sol";
import {SwapGuardModule} from "../src/modules/SwapGuardModule.sol";
import {Script} from "forge-std/Script.sol";

/// @notice Deploy the Phase 3 stack: registry + anchor + both reference modules.
/// Usage: forge script script/DeployPhase3.s.sol:DeployPhase3 \
///          --rpc-url https://sepolia.base.org --broadcast --sender <funded-sender>
/// (startBroadcast() with no key: use --sender/--unlocked/keystore per environment.)
contract DeployPhase3 is Script {
    event DeployedPhase3(address registry, address anchor, address erc20Module, address swapGuard, uint256 chainId);

    function run() external returns (PolicyRegistry registry, ComplianceAnchor anchor) {
        vm.startBroadcast();
        registry = new PolicyRegistry();
        anchor = new ComplianceAnchor();
        ERC20SpendModule erc20Module = new ERC20SpendModule(address(registry));
        SwapGuardModule swapGuard = new SwapGuardModule(address(registry));
        vm.stopBroadcast();

        emit DeployedPhase3(address(registry), address(anchor), address(erc20Module), address(swapGuard), block.chainid);
    }
}
