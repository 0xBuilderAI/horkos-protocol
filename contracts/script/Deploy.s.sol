// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PolicyRegistry} from "../src/PolicyRegistry.sol";
import {Script} from "forge-std/Script.sol";

/// @notice Deploy PolicyRegistry to Base Sepolia (chain 84532).
/// Requires env: PRIVATE_KEY (deployer; this key funds NO user money — the
/// registry is non-upgradable and has no admin, so the deployer retains no
/// privilege after deployment), optionally ETHERSCAN_API_KEY for `forge verify`.
contract Deploy is Script {
    event Deployed(address indexed registry, address deployer, uint256 chainId);

    function run() external returns (PolicyRegistry registry) {
        uint256 deployerKey = vm.envUint("PRIVATE_KEY");
        vm.startBroadcast(deployerKey);
        registry = new PolicyRegistry();
        vm.stopBroadcast();

        emit Deployed(address(registry), msg.sender, block.chainid);
    }
}
