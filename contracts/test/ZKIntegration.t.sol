// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PolicyRegistry} from "../src/PolicyRegistry.sol";
import {PolicyCommitmentRegistry} from "../src/zk/PolicyCommitmentRegistry.sol";
import {ZKComplianceVerifier} from "../src/zk/ZKComplianceVerifier.sol";
import {Groth16Verifier} from "../src/zk/GeneratedGroth16Verifier.sol";
import {Test} from "forge-std/Test.sol";

/// @dev Integration: REAL generated Groth16 verifier (spike fixture, dev ceremony)
///      + wrapper + commitment registry + core registry usedNonce binding.
///      Signal 2 below is the Poseidon intent commitment (variant B), NOT an
///      EIP-712 hash — binding to the executed tx is by offchain recomputation
///      from calldata (see spec D11); this test pins the onchain path.
contract ZKIntegrationTest is Test {
    bytes32 internal constant SIG_COMMITMENT = bytes32(0x2488ec328a676c416099577eb7b42c18342db0673bf2cbb19b0c3024433d312c);
    bytes32 internal constant SIG_ALLOWLIST_ROOT = bytes32(0x0609aee23130fe66087fa34871d3a59aa9beecd9424d64197615f882095ac3fd);
    bytes32 internal constant SIG_INTENT = bytes32(0x21ae8f8414905a1ab6502e9b71ae43dbde58d7628285eafdbca8d91d5136775d);
    bytes32 internal constant SIG_NULLIFIER = bytes32(0x0b6d803f31d7ef36c7fcfc9bf8c83ac6ce66480dc6d4d94fd03726dc23bfdbc1);
    bytes32 internal constant SIG_STATE_BEFORE = bytes32(0x09a625d648183ddc23ca9ffa3794a86649fa781a3f393088d524ac6e82bf8469);
    bytes32 internal constant SIG_STATE_AFTER = bytes32(0x15e1b5bb993b6759226439b177c5a0596cb561913bea952cb9c03d002eab1533);
    address internal constant ASSET = 0x1111111111111111111111111111111111111111;
    address internal constant TARGET = 0x2222222222222222222222222222222222222222;
    uint256 internal constant NOW_TS = 1700000000;
    uint256 internal constant NONCE = 7;

    PolicyRegistry internal registry;
    PolicyCommitmentRegistry internal commitments;
    ZKComplianceVerifier internal wrapper;

    uint256 internal ownerKey = 0xA11CE;
    uint256 internal agentKey = 0xB0B5EED;
    address internal owner;
    address internal agent;

    function setUp() public {
        vm.warp(NOW_TS);
        owner = vm.addr(ownerKey);
        agent = vm.addr(agentKey);
        vm.deal(owner, 100 ether);

        registry = new PolicyRegistry();
        commitments = new PolicyCommitmentRegistry(address(registry));
        Groth16Verifier groth16 = new Groth16Verifier();
        wrapper = new ZKComplianceVerifier(address(registry), address(commitments), address(groth16));

        address[] memory targets = new address[](1);
        targets[0] = TARGET;
        vm.prank(owner);
        uint256 policyId = registry.createPolicy(agent, 10 ether, 10 ether, targets, NOW_TS + 2592000);
        assertEq(policyId, 1);
        vm.prank(owner);
        registry.deposit{value: 1 ether}(policyId);

        // Execute the canonical intent (nonce 7) so usedNonce[1][7] is true (D6).
        PolicyRegistry.Intent memory intent = PolicyRegistry.Intent({
            policyId: 1,
            targetContract: TARGET,
            functionSelector: bytes4(0xa9059cbb),
            calldataPayload: hex"a9059cbb00000000000000000000000022222222222222222222222222222222222222220000000000000000000000000000000000000000000000000000000003938700",
            value: 0,
            timestamp: NOW_TS + 3600,
            nonce: NONCE
        });
        bytes32 structHash = keccak256(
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
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", registry.domainSeparator(), structHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(agentKey, digest);
        registry.verifyAndExecuteIntent(intent, abi.encodePacked(r, s, v));

        vm.prank(owner);
        commitments.registerCommitment(1, ASSET, SIG_COMMITMENT, SIG_ALLOWLIST_ROOT, SIG_STATE_BEFORE);
    }

    function _fixtureProof() internal pure returns (uint256[8] memory proof) {
        proof = [3970291917122768313985176466521885828603761404131053924364521918839344338515, 13505995559188413283511501088873075235264372406895771575452242372875412395268, 5557421886910639413942434341390648964895254007663880364468041517514545000012, 9075979218467055340007901527941491304598336727694211095176579428173822328261, 4888521401892018192136369347797626944093918130490217894178549897192572790165, 19319449261920363002391642530717757930251181739661410468057121544101097916828, 6090473114269971852705834091768604751514622801776754889108979281002606743522, 4586497083559229713416764176499581088290024135766345182438565067334599742606];
        // flattened in Solidity G2 order [a0,a1,b01,b00,b11,b10,c0,c1] (snarkjs exportSolidityCalldata)
    }

    function test_RealFixtureProofVerifiesAndAdvancesState() public {
        // View passthrough (dashboard path): no state/nullifier checks, Groth16 only.
        assertTrue(
            wrapper.verifyProof(
                1, ASSET, NONCE, SIG_COMMITMENT, SIG_ALLOWLIST_ROOT, SIG_INTENT, SIG_NULLIFIER,
                SIG_STATE_BEFORE, SIG_STATE_AFTER, NOW_TS, _fixtureProof()
            )
        );

        wrapper.submitProof(
            1, ASSET, NONCE, SIG_COMMITMENT, SIG_ALLOWLIST_ROOT, SIG_INTENT, SIG_NULLIFIER,
            SIG_STATE_BEFORE, SIG_STATE_AFTER, NOW_TS, _fixtureProof()
        );
        assertEq(wrapper.currentSpendState(1, ASSET), SIG_STATE_AFTER);
        assertTrue(wrapper.usedNullifier(SIG_NULLIFIER));

        // Replay: same proof must be rejected (state has advanced; the state
        // check fires before the nullifier check in the wrapper).
        vm.expectRevert(
            abi.encodeWithSelector(ZKComplianceVerifier.StateMismatch.selector, uint256(1), ASSET)
        );
        wrapper.submitProof(
            1, ASSET, NONCE, SIG_COMMITMENT, SIG_ALLOWLIST_ROOT, SIG_INTENT, SIG_NULLIFIER,
            SIG_STATE_BEFORE, SIG_STATE_AFTER, NOW_TS, _fixtureProof()
        );
    }
}
