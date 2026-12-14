// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PolicyRegistry} from "../src/PolicyRegistry.sol";
import {PolicyCommitmentRegistry} from "../src/zk/PolicyCommitmentRegistry.sol";
import {ZKComplianceVerifier} from "../src/zk/ZKComplianceVerifier.sol";
import {Groth16Verifier} from "../src/zk/GeneratedGroth16Verifier.sol";
import {Test} from "forge-std/Test.sol";

/// @dev Integration (Phase 5): REAL generated Groth16 verifier (swap-scope
///      circuit C, dev ceremony) + wrapper + commitment registry + core
///      usedNonce binding, using the canonical swap fixture
///      (contracts/test/fixtures/zk-test-vector-swap.json). Signal 2 is the
///      Poseidon intent commitment (variant B/C semantics, spec D11) — binding
///      to the executed tx is by offchain recomputation from calldata.
contract ZKIntegrationTest is Test {
    bytes32 internal constant SIG_COMMITMENT = bytes32(0x1125dccb138af6c2b5af1b04818c0a6559b057a193ba413e9e26fba479c8401d);
    bytes32 internal constant SIG_ALLOWLIST_ROOT = bytes32(0x2d4abb742a6dbcf9e96c57fff6c0e6f542ed9f2ec170c0cd639c3da6681593c7);
    bytes32 internal constant SIG_INTENT = bytes32(0x03ade2c24fbd6d6325a08a252fb9916bb423e1b57a3d04009afca81687a407f6);
    bytes32 internal constant SIG_NULLIFIER = bytes32(0x0b6d803f31d7ef36c7fcfc9bf8c83ac6ce66480dc6d4d94fd03726dc23bfdbc1);
    bytes32 internal constant SIG_STATE_BEFORE = bytes32(0x0af87fc8e3efcb5e72e33256b8a1c44a03a3c929f7d64cba5dbf60ad727e413b);
    bytes32 internal constant SIG_STATE_AFTER = bytes32(0x1ece3f0b0fcd623000f3b22ed4f08d148eae8458de397a9229a4209ec11b8f5a);
    address internal constant ROUTER = 0x3333333333333333333333333333333333333333;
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
        targets[0] = ROUTER;
        vm.prank(owner);
        uint256 policyId = registry.createPolicy(agent, 10 ether, 10 ether, targets, NOW_TS + 2592000);
        assertEq(policyId, 1);
        vm.prank(owner);
        registry.deposit{value: 1 ether}(policyId);

        // Execute the canonical ETH-in swap intent (nonce 7) so usedNonce[1][7] is true (D6).
        PolicyRegistry.Intent memory intent = PolicyRegistry.Intent({
            policyId: 1,
            targetContract: ROUTER,
            functionSelector: bytes4(0x7ff36ab5),
            calldataPayload: hex"7ff36ab50000000000000000000000000000000000000000000000000000000003473bc000000000000000000000000000000000000000000000000000000000000000800000000000000000000000004444444444444444444444444444444444444444000000000000000000000000000000000000000000000000000000006553ff10000000000000000000000000000000000000000000000000000000000000000200000000000000000000000066666666666666666666666666666666666666660000000000000000000000007777777777777777777777777777777777777777",
            value: 60000000,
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
        commitments.registerCommitment(1, address(0), SIG_COMMITMENT, SIG_ALLOWLIST_ROOT, SIG_STATE_BEFORE);
    }

    function _fixtureProof() internal pure returns (uint256[8] memory proof) {
        proof = [21655631039564508536916386388571668330758474354989766073127524133523693367105, 17397931151888666580409236155544170625363122938787536230085480962904660960266, 2734164780712921738542359004626620835435075578500511004657020446123669484495, 12734048898735390557113118254406271168418711151964084768245733836078420463530, 14682998789817347176168663104613853667712717612544554367641154355375993418937, 3282672148750530834243230518355720947241473585284558006558684216755450696563, 16008601851929326385533578451166630386890335425546189064573561672930263749956, 11839082730199506367945705054192326793394130985764042013191634478045013877081];
    }

    function test_RealSwapFixtureProofVerifiesAndAdvancesState() public {
        assertTrue(
            wrapper.verifyProof(
                1, address(0), NONCE, SIG_COMMITMENT, SIG_ALLOWLIST_ROOT, SIG_INTENT, SIG_NULLIFIER,
                SIG_STATE_BEFORE, SIG_STATE_AFTER, NOW_TS, _fixtureProof()
            )
        );

        wrapper.submitProof(
            1, address(0), NONCE, SIG_COMMITMENT, SIG_ALLOWLIST_ROOT, SIG_INTENT, SIG_NULLIFIER,
            SIG_STATE_BEFORE, SIG_STATE_AFTER, NOW_TS, _fixtureProof()
        );
        assertEq(wrapper.currentSpendState(1, address(0)), SIG_STATE_AFTER);
        assertTrue(wrapper.usedNullifier(SIG_NULLIFIER));

        vm.expectRevert(
            abi.encodeWithSelector(ZKComplianceVerifier.StateMismatch.selector, uint256(1), address(0))
        );
        wrapper.submitProof(
            1, address(0), NONCE, SIG_COMMITMENT, SIG_ALLOWLIST_ROOT, SIG_INTENT, SIG_NULLIFIER,
            SIG_STATE_BEFORE, SIG_STATE_AFTER, NOW_TS, _fixtureProof()
        );
    }
}
