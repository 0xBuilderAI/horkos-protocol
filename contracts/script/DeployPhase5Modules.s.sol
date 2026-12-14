// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TimeWindowModule} from "../src/modules/TimeWindowModule.sol";
import {SlippageFloorModule} from "../src/modules/SlippageFloorModule.sol";
import {OraclePauseModule} from "../src/modules/OraclePauseModule.sol";
import {Script} from "forge-std/Script.sol";

/// @notice Deploy the Phase 5 strategy-guardrail modules against an existing registry.
/// Requires env REGISTRY_ADDRESS.
/// Usage: REGISTRY_ADDRESS=0x… forge script script/DeployPhase5Modules.s.sol:DeployPhase5Modules \
///          --rpc-url https://sepolia.base.org --broadcast --sender <funded-sender>
contract DeployPhase5Modules is Script {
    event DeployedPhase5Modules(address timeWindow, address slippageFloor, address oraclePause, uint256 chainId);

    function run() external returns (TimeWindowModule tw, SlippageFloorModule sf, OraclePauseModule op) {
        address registry = vm.envAddress("REGISTRY_ADDRESS");
        vm.startBroadcast();
        tw = new TimeWindowModule(registry);
        sf = new SlippageFloorModule(registry);
        op = new OraclePauseModule(registry);
        vm.stopBroadcast();

        emit DeployedPhase5Modules(address(tw), address(sf), address(op), block.chainid);
    }
}
