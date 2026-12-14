// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PolicyCommitmentRegistry} from "../src/zk/PolicyCommitmentRegistry.sol";
import {ZKComplianceVerifier} from "../src/zk/ZKComplianceVerifier.sol";
import {Groth16Verifier} from "../src/zk/GeneratedGroth16Verifier.sol";
import {Script} from "forge-std/Script.sol";

/// @notice Deploy the Phase 4 ZK stack against an existing core registry.
/// Requires env REGISTRY_ADDRESS (deployed PolicyRegistry).
/// ⚠️ The generated Groth16 verifier in this repo uses a DEV ceremony
/// (throwaway setup) — Sepolia/testnet only. Production requires the MPC
/// ceremony of spec D10 before mainnet deployment.
/// Usage: REGISTRY_ADDRESS=0x… forge script script/DeployPhase4.s.sol:DeployPhase4 \
///          --rpc-url https://sepolia.base.org --broadcast --sender <funded-sender>
contract DeployPhase4 is Script {
    event DeployedPhase4(address commitments, address zkVerifier, address groth16Verifier, uint256 chainId);

    function run() external returns (PolicyCommitmentRegistry commitments, ZKComplianceVerifier zkVerifier) {
        address registry = vm.envAddress("REGISTRY_ADDRESS");
        vm.startBroadcast();
        Groth16Verifier groth16 = new Groth16Verifier();
        commitments = new PolicyCommitmentRegistry(registry);
        zkVerifier = new ZKComplianceVerifier(registry, address(commitments), address(groth16));
        vm.stopBroadcast();

        emit DeployedPhase4(address(commitments), address(zkVerifier), address(groth16), block.chainid);
    }
}
