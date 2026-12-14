// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PolicyRegistry} from "../src/PolicyRegistry.sol";
import {PolicyCommitmentRegistry} from "../src/zk/PolicyCommitmentRegistry.sol";
import {ZKComplianceVerifier} from "../src/zk/ZKComplianceVerifier.sol";
import {Test} from "forge-std/Test.sol";

/// @dev This repo's pinned forge-std predates `vm.expectEmit`/`recordLogs`
///      in its Vm interface; declare the cheatcodes locally (same hevm
///      address, same Log ABI as modern forge-std) just for event asserts.
interface IVmLogs {
    struct Log {
        bytes32[] topics;
        bytes data;
        address emitter;
    }

    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory);
}

/// @dev Minimal stand-in target for executing real signed intents through the
///      core registry (so `usedNonce` is genuinely set by execution, D6).
contract ZkMockTarget {
    uint256 public callCount;

    function execute(uint256) external payable returns (uint256) {
        callCount++;
        return 1;
    }

    fallback() external payable {
        callCount++;
    }

    receive() external payable {
        callCount++;
    }
}

/// @dev Configurable Groth16 stub — TESTS ONLY. Production wiring must use the
///      generated verifier from the circuit spike; this stub never ships.
///      Optionally enforces an exact expected public-signal array (used to
///      lock the wrapper's `_signals()` order without recording in `view`).
contract MockGroth16Verifier {
    bool public result;
    bool public checkSignals;
    uint256[9] public expectedSignals;

    constructor(bool result_) {
        result = result_;
    }

    function setResult(bool result_) external {
        result = result_;
    }

    function setExpectedSignals(uint256[9] memory signals, bool check) external {
        expectedSignals = signals;
        checkSignals = check;
    }

    function verifyProof(
        uint256[2] memory,
        uint256[2][2] memory,
        uint256[2] memory,
        uint256[9] memory pubSignals
    ) external view returns (bool) {
        if (checkSignals) {
            for (uint256 i = 0; i < 9; ++i) {
                if (pubSignals[i] != expectedSignals[i]) return false;
            }
            return true;
        }
        return result;
    }
}

contract ZKComplianceTest is Test {
    // This forge-std version predates assertFalse.
    function assertFalse(bool condition) internal pure {
        assertTrue(!condition);
    }

    address internal constant HEVM_ADDRESS = 0x7109709ECfa91a80626fF3989D68f67F5b1DD12D;

    function _recordLogs() internal {
        IVmLogs(HEVM_ADDRESS).recordLogs();
    }

    function _lastLog(address emitter, bytes32 sigHash) internal returns (IVmLogs.Log memory log) {
        IVmLogs.Log[] memory logs = IVmLogs(HEVM_ADDRESS).getRecordedLogs();
        assertTrue(logs.length > 0, "expected at least one log");
        log = logs[logs.length - 1];
        assertEq(log.emitter, emitter);
        assertEq(log.topics[0], sigHash);
    }

    PolicyRegistry internal registry;
    PolicyCommitmentRegistry internal commitments;
    ZKComplianceVerifier internal verifier;
    MockGroth16Verifier internal groth16;
    ZkMockTarget internal allowedTarget;

    uint256 internal constant OWNER_KEY = 0xA11CE;
    uint256 internal constant AGENT_KEY = 0xB0B5EED;
    address internal owner;
    address internal agent;

    uint256 internal constant PER_TX = 1 ether;
    uint256 internal constant PER_DAY = 1.5 ether;
    uint256 internal constant T0 = 1_700_000_000;

    address internal constant NATIVE = address(0);
    address internal constant TOKEN = address(0x7E57);

    bytes32 internal constant POLICY_COMMITMENT = keccak256("zk.policyCommitment.v1");
    bytes32 internal constant POLICY_COMMITMENT_V2 = keccak256("zk.policyCommitment.v2");
    bytes32 internal constant ALLOWLIST_ROOT = keccak256("zk.allowlistRoot.v1");
    bytes32 internal constant ALLOWLIST_ROOT_V2 = keccak256("zk.allowlistRoot.v2");
    bytes32 internal constant INITIAL_STATE = keccak256("zk.spendState.initial");
    bytes32 internal constant INITIAL_STATE_V2 = keccak256("zk.spendState.initial.v2");
    bytes32 internal constant STATE_1 = keccak256("zk.spendState.after1");
    bytes32 internal constant STATE_2 = keccak256("zk.spendState.after2");
    bytes32 internal constant INTENT_HASH = keccak256("zk.intentHashStruct");
    bytes32 internal constant NULLIFIER_1 = keccak256("zk.nullifier.1");
    bytes32 internal constant NULLIFIER_2 = keccak256("zk.nullifier.2");

    uint256 internal policyId;

    function setUp() public {
        vm.warp(T0);
        owner = vm.addr(OWNER_KEY);
        agent = vm.addr(AGENT_KEY);

        registry = new PolicyRegistry();
        allowedTarget = new ZkMockTarget();
        commitments = new PolicyCommitmentRegistry(address(registry));
        groth16 = new MockGroth16Verifier(true);
        verifier = new ZKComplianceVerifier(address(registry), address(commitments), address(groth16));

        vm.deal(owner, 100 ether);

        policyId = _createPolicy();
        _fund(policyId, 10 ether);
    }

    // ---------------------------------------------------------------
    // Helpers (signing pattern follows PolicyRegistry.t.sol)
    // ---------------------------------------------------------------

    function _createPolicy() internal returns (uint256 id) {
        address[] memory targets = new address[](1);
        targets[0] = address(allowedTarget);
        vm.prank(owner);
        id = registry.createPolicy(agent, PER_TX, PER_DAY, targets, T0 + 30 days);
    }

    function _fund(uint256 id, uint256 amount) internal {
        vm.prank(owner);
        registry.deposit{value: amount}(id);
    }

    function _executeIntent(uint256 id, uint256 nonce, uint256 value) internal {
        PolicyRegistry.Intent memory intent = PolicyRegistry.Intent({
            policyId: id,
            targetContract: address(allowedTarget),
            functionSelector: bytes4(keccak256("execute(uint256)")),
            calldataPayload: abi.encodeWithSignature("execute(uint256)", uint256(123)),
            value: value,
            timestamp: block.timestamp + 1 hours,
            nonce: nonce
        });
        registry.verifyAndExecuteIntent(intent, _sign(intent));
        assertTrue(registry.usedNonce(id, nonce), "core nonce must be used after execution");
    }

    function _sign(PolicyRegistry.Intent memory intent) internal view returns (bytes memory) {
        bytes32 digest =
            keccak256(abi.encodePacked("\x19\x01", registry.domainSeparator(), _structHash(intent)));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(AGENT_KEY, digest);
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

    function _registerNative() internal {
        vm.prank(owner);
        commitments.registerCommitment(policyId, NATIVE, POLICY_COMMITMENT, ALLOWLIST_ROOT, INITIAL_STATE);
    }

    function _proofArgs()
        internal
        view
        returns (
            uint256,
            address,
            uint256,
            bytes32,
            bytes32,
            bytes32,
            bytes32,
            bytes32,
            bytes32,
            uint256,
            uint256[8] memory
        )
    {
        // Flattened [a0, a1, b00, b01, b10, b11, c0, c1]
        uint256[8] memory proof =
            [uint256(1), uint256(2), uint256(3), uint256(4), uint256(5), uint256(6), uint256(7), uint256(8)];
        return (
            policyId, NATIVE, 1, POLICY_COMMITMENT, ALLOWLIST_ROOT, INTENT_HASH, NULLIFIER_1, INITIAL_STATE, STATE_1,
            block.timestamp, proof
        );
    }

    /// @dev Register the native commitment and genuinely execute nonce 1 (+2).
    function _setupProofReady() internal {
        _registerNative();
        _executeIntent(policyId, 1, 0.4 ether);
        _executeIntent(policyId, 2, 0.4 ether);
    }

    // ---------------------------------------------------------------
    // PolicyCommitmentRegistry
    // ---------------------------------------------------------------

    function test_RegisterCommitment_snapshotsCoreFieldsAndEmits() public {
        // Spend first so snapSpent/snapWindowStart are non-trivial snapshots.
        _executeIntent(policyId, 1, 0.4 ether);
        uint256 registerTs = block.timestamp + 1 hours;
        vm.warp(registerTs);

        _recordLogs();
        vm.prank(owner);
        commitments.registerCommitment(policyId, NATIVE, POLICY_COMMITMENT, ALLOWLIST_ROOT, INITIAL_STATE);
        {
            IVmLogs.Log memory log = _lastLog(
                address(commitments),
                keccak256("CommitmentRegistered(uint256,address,uint256,bytes32,bytes32,bytes32)")
            );
            assertEq(log.topics[1], bytes32(policyId));
            assertEq(log.topics[2], bytes32(uint256(uint160(NATIVE))));
            (uint256 v, bytes32 pc0, bytes32 root0, bytes32 init0) =
                abi.decode(log.data, (uint256, bytes32, bytes32, bytes32));
            assertEq(v, 1);
            assertEq(pc0, POLICY_COMMITMENT);
            assertEq(root0, ALLOWLIST_ROOT);
            assertEq(init0, INITIAL_STATE);
        }

        (
            bytes32 pc,
            bytes32 root,
            bytes32 initState,
            bool registered,
            uint256 version,
            uint256 snapMaxPerTx,
            uint256 snapMaxPerDay,
            uint256 snapExpiry,
            uint256 snapWindowStart,
            uint256 snapSpent,
            uint256 snapTimestamp
        ) = commitments.getCommitment(policyId, NATIVE);

        assertEq(pc, POLICY_COMMITMENT);
        assertEq(root, ALLOWLIST_ROOT);
        assertEq(initState, INITIAL_STATE);
        assertTrue(registered);
        assertEq(version, 1);
        assertEq(snapMaxPerTx, PER_TX);
        assertEq(snapMaxPerDay, PER_DAY);
        assertEq(snapExpiry, T0 + 30 days);
        assertEq(snapWindowStart, T0); // core windowStart from creation
        assertEq(snapSpent, 0.4 ether); // core spentInWindow at registration
        assertEq(snapTimestamp, registerTs);
    }

    function test_RegisterCommitment_ownerOnly() public {
        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(
                PolicyCommitmentRegistry.NotPolicyOwner.selector, policyId, agent
            )
        );
        commitments.registerCommitment(policyId, NATIVE, POLICY_COMMITMENT, ALLOWLIST_ROOT, INITIAL_STATE);
    }

    function test_RegisterCommitment_oneShotPerVersionPerAsset() public {
        _registerNative();

        // Second registration for the SAME (policyId, asset) reverts...
        vm.prank(owner);
        vm.expectRevert(
            abi.encodeWithSelector(PolicyCommitmentRegistry.AlreadyRegistered.selector, policyId, NATIVE)
        );
        commitments.registerCommitment(policyId, NATIVE, POLICY_COMMITMENT_V2, ALLOWLIST_ROOT_V2, INITIAL_STATE_V2);

        // ...but a different asset is a distinct key and registers at v1.
        vm.prank(owner);
        commitments.registerCommitment(policyId, TOKEN, POLICY_COMMITMENT, ALLOWLIST_ROOT, INITIAL_STATE);
        (,,,, uint256 tokenVersion,,,,,,) = commitments.getCommitment(policyId, TOKEN);
        assertEq(tokenVersion, 1);
    }

    function test_SupersedeCommitment_ownerOnlyIncrementsVersionAndResnapshots() public {
        _registerNative();
        _executeIntent(policyId, 1, 0.4 ether);
        uint256 supersedeTs = block.timestamp + 2 hours;
        vm.warp(supersedeTs);

        // Non-owner cannot supersede.
        vm.prank(agent);
        vm.expectRevert(
            abi.encodeWithSelector(PolicyCommitmentRegistry.NotPolicyOwner.selector, policyId, agent)
        );
        commitments.supersedeCommitment(policyId, NATIVE, POLICY_COMMITMENT_V2, ALLOWLIST_ROOT_V2, INITIAL_STATE_V2);

        _recordLogs();
        vm.prank(owner);
        commitments.supersedeCommitment(policyId, NATIVE, POLICY_COMMITMENT_V2, ALLOWLIST_ROOT_V2, INITIAL_STATE_V2);
        {
            IVmLogs.Log memory log = _lastLog(
                address(commitments),
                keccak256("CommitmentSuperseded(uint256,address,uint256,bytes32,bytes32,bytes32)")
            );
            assertEq(log.topics[1], bytes32(policyId));
            assertEq(log.topics[2], bytes32(uint256(uint160(NATIVE))));
            (uint256 v, bytes32 pc0, bytes32 root0, bytes32 init0) =
                abi.decode(log.data, (uint256, bytes32, bytes32, bytes32));
            assertEq(v, 2);
            assertEq(pc0, POLICY_COMMITMENT_V2);
            assertEq(root0, ALLOWLIST_ROOT_V2);
            assertEq(init0, INITIAL_STATE_V2);
        }

        (
            bytes32 pc,
            bytes32 root,
            bytes32 initState,
            bool registered,
            uint256 version,
            uint256 snapMaxPerTx,
            uint256 snapMaxPerDay,
            uint256 snapExpiry,
            uint256 snapWindowStart,
            uint256 snapSpent,
            uint256 snapTimestamp
        ) = commitments.getCommitment(policyId, NATIVE);

        assertEq(pc, POLICY_COMMITMENT_V2);
        assertEq(root, ALLOWLIST_ROOT_V2);
        assertEq(initState, INITIAL_STATE_V2);
        assertTrue(registered);
        assertEq(version, 2);
        assertEq(snapMaxPerTx, PER_TX);
        assertEq(snapMaxPerDay, PER_DAY);
        assertEq(snapExpiry, T0 + 30 days);
        assertEq(snapWindowStart, T0);
        assertEq(snapSpent, 0.4 ether);
        assertEq(snapTimestamp, supersedeTs);
    }

    function test_SupersedeCommitment_notRegisteredReverts() public {
        vm.prank(owner);
        vm.expectRevert(
            abi.encodeWithSelector(PolicyCommitmentRegistry.NotRegistered.selector, policyId, NATIVE)
        );
        commitments.supersedeCommitment(policyId, NATIVE, POLICY_COMMITMENT_V2, ALLOWLIST_ROOT_V2, INITIAL_STATE_V2);
    }

    function test_RegisterCommitment_unknownPolicyReverts() public {
        vm.prank(owner);
        vm.expectRevert(
            abi.encodeWithSelector(PolicyRegistry.PolicyNotFound.selector, uint256(999))
        );
        commitments.registerCommitment(999, NATIVE, POLICY_COMMITMENT, ALLOWLIST_ROOT, INITIAL_STATE);
    }

    function test_GetCommitment_unregisteredReturnsZeroes() public {
        (bytes32 pc,, bytes32 initState, bool registered, uint256 version,,,,,,) =
            commitments.getCommitment(policyId, TOKEN);
        assertEq(pc, bytes32(0));
        assertEq(initState, bytes32(0));
        assertFalse(registered);
        assertEq(version, 0);
    }

    // ---------------------------------------------------------------
    // ZKComplianceVerifier — submitProof
    // ---------------------------------------------------------------

    function test_SubmitProof_happyPath_advancesStateMarksNullifierEmits() public {
        _setupProofReady();
        assertEq(verifier.getCurrentSpendState(policyId, NATIVE), INITIAL_STATE); // unset = initial

        _recordLogs();

        (
            uint256 pid,
            address asset,
            uint256 nonce,
            bytes32 pc,
            bytes32 root,
            bytes32 ih,
            bytes32 nul,
            bytes32 before_,
            bytes32 after_,
            uint256 nowTs,
            uint256[8] memory proof
        ) = _proofArgs();
        verifier.submitProof(pid, asset, nonce, pc, root, ih, nul, before_, after_, nowTs, proof);

        {
            IVmLogs.Log memory log = _lastLog(
                address(verifier), keccak256("ProofVerified(uint256,address,bytes32,bytes32,bytes32)")
            );
            assertEq(log.topics[1], bytes32(pid));
            assertEq(log.topics[2], bytes32(uint256(uint160(asset))));
            (bytes32 ih0, bytes32 nul0, bytes32 after0) = abi.decode(log.data, (bytes32, bytes32, bytes32));
            assertEq(ih0, ih);
            assertEq(nul0, nul);
            assertEq(after0, after_);
        }

        assertEq(verifier.getCurrentSpendState(policyId, NATIVE), STATE_1);
        assertEq(verifier.currentSpendState(policyId, NATIVE), STATE_1);
        assertTrue(verifier.usedNullifier(NULLIFIER_1));
    }

    function test_SubmitProof_secondChainedProofSucceeds() public {
        _setupProofReady();
        (
            uint256 pid,
            address asset,
            uint256 nonce,
            bytes32 pc,
            bytes32 root,
            bytes32 ih,
            bytes32 nul,
            bytes32 before_,
            bytes32 after_,
            uint256 nowTs,
            uint256[8] memory proof
        ) = _proofArgs();
        verifier.submitProof(pid, asset, nonce, pc, root, ih, nul, before_, after_, nowTs, proof);

        // Second proof chains from STATE_1, fresh nullifier, executed nonce 2.
        verifier.submitProof(
            pid, asset, 2, pc, root, ih, NULLIFIER_2, STATE_1, STATE_2, nowTs, proof
        );
        assertEq(verifier.getCurrentSpendState(policyId, NATIVE), STATE_2);
        assertTrue(verifier.usedNullifier(NULLIFIER_2));
    }

    function test_SubmitProof_replayedNullifierReverts() public {
        _setupProofReady();
        (
            uint256 pid,
            address asset,
            uint256 nonce,
            bytes32 pc,
            bytes32 root,
            bytes32 ih,
            bytes32 nul,
            bytes32 before_,
            bytes32 after_,
            uint256 nowTs,
            uint256[8] memory proof
        ) = _proofArgs();
        verifier.submitProof(pid, asset, nonce, pc, root, ih, nul, before_, after_, nowTs, proof);

        // Replay attempt: correct current state (STATE_1) and an executed
        // nonce (2), but the already-spent NULLIFIER_1.
        vm.expectRevert(
            abi.encodeWithSelector(ZKComplianceVerifier.NullifierUsed.selector, NULLIFIER_1)
        );
        verifier.submitProof(pid, asset, 2, pc, root, ih, NULLIFIER_1, STATE_1, STATE_2, nowTs, proof);
        assertEq(verifier.getCurrentSpendState(policyId, NATIVE), STATE_1); // state must not advance
    }

    function test_SubmitProof_wrongStateBeforeReverts() public {
        _setupProofReady();
        (
            uint256 pid,
            address asset,
            uint256 nonce,
            bytes32 pc,
            bytes32 root,
            bytes32 ih,
            bytes32 nul,
            ,
            bytes32 after_,
            uint256 nowTs,
            uint256[8] memory proof
        ) = _proofArgs();

        // Current state is INITIAL_STATE; claiming STATE_1 as "before" lies.
        vm.expectRevert(
            abi.encodeWithSelector(ZKComplianceVerifier.StateMismatch.selector, pid, asset)
        );
        verifier.submitProof(pid, asset, nonce, pc, root, ih, nul, STATE_1, after_, nowTs, proof);
    }

    function test_SubmitProof_commitmentMismatchReverts() public {
        _setupProofReady();
        (
            uint256 pid,
            address asset,
            uint256 nonce,
            bytes32 pc,
            bytes32 root,
            bytes32 ih,
            bytes32 nul,
            bytes32 before_,
            bytes32 after_,
            uint256 nowTs,
            uint256[8] memory proof
        ) = _proofArgs();

        vm.expectRevert(
            abi.encodeWithSelector(ZKComplianceVerifier.CommitmentMismatch.selector, pid, asset)
        );
        verifier.submitProof(
            pid, asset, nonce, keccak256("wrong.commitment"), root, ih, nul, before_, after_, nowTs, proof
        );

        vm.expectRevert(
            abi.encodeWithSelector(ZKComplianceVerifier.CommitmentMismatch.selector, pid, asset)
        );
        verifier.submitProof(
            pid, asset, nonce, pc, keccak256("wrong.root"), ih, nul, before_, after_, nowTs, proof
        );
    }

    function test_SubmitProof_nonceNotExecutedReverts() public {
        _registerNative();
        _executeIntent(policyId, 1, 0.4 ether); // nonce 999 deliberately NOT executed
        (
            uint256 pid,
            address asset,
            ,
            bytes32 pc,
            bytes32 root,
            bytes32 ih,
            bytes32 nul,
            bytes32 before_,
            bytes32 after_,
            uint256 nowTs,
            uint256[8] memory proof
        ) = _proofArgs();

        vm.expectRevert(
            abi.encodeWithSelector(ZKComplianceVerifier.NonceNotExecuted.selector, pid, uint256(999))
        );
        verifier.submitProof(pid, asset, 999, pc, root, ih, nul, before_, after_, nowTs, proof);
    }

    function test_SubmitProof_unregisteredAssetReverts() public {
        _executeIntent(policyId, 1, 0.4 ether);
        (
            uint256 pid,
            ,
            uint256 nonce,
            bytes32 pc,
            bytes32 root,
            bytes32 ih,
            bytes32 nul,
            bytes32 before_,
            bytes32 after_,
            uint256 nowTs,
            uint256[8] memory proof
        ) = _proofArgs();

        vm.expectRevert(
            abi.encodeWithSelector(ZKComplianceVerifier.NotRegistered.selector, pid, TOKEN)
        );
        verifier.submitProof(pid, TOKEN, nonce, pc, root, ih, nul, before_, after_, nowTs, proof);
    }

    function test_SubmitProof_invalidProofRevertsAndDoesNotAdvance() public {
        _setupProofReady();
        groth16.setResult(false);
        (
            uint256 pid,
            address asset,
            uint256 nonce,
            bytes32 pc,
            bytes32 root,
            bytes32 ih,
            bytes32 nul,
            bytes32 before_,
            bytes32 after_,
            uint256 nowTs,
            uint256[8] memory proof
        ) = _proofArgs();

        vm.expectRevert(ZKComplianceVerifier.InvalidProof.selector);
        verifier.submitProof(pid, asset, nonce, pc, root, ih, nul, before_, after_, nowTs, proof);

        assertEq(verifier.getCurrentSpendState(policyId, NATIVE), INITIAL_STATE);
        assertFalse(verifier.usedNullifier(NULLIFIER_1));
    }

    function test_SubmitProof_oldNowTsAccepted_noFreshnessRejectionD6() public {
        _setupProofReady();
        (
            uint256 pid,
            address asset,
            uint256 nonce,
            bytes32 pc,
            bytes32 root,
            bytes32 ih,
            bytes32 nul,
            bytes32 before_,
            bytes32 after_,
            ,
            uint256[8] memory proof
        ) = _proofArgs();

        // D6: attestation is post-execution; nowTs is the execution-time
        // signal circuit-checked vs expiry/deadline — a proof submitted long
        // after execution must NOT be rejected for staleness by this contract.
        vm.warp(block.timestamp + 30 days);
        verifier.submitProof(pid, asset, nonce, pc, root, ih, nul, before_, after_, T0, proof);
        assertEq(verifier.getCurrentSpendState(policyId, NATIVE), STATE_1);
    }

    function test_SubmitProof_perAssetStateIsIndependent() public {
        _registerNative();
        vm.prank(owner);
        commitments.registerCommitment(policyId, TOKEN, POLICY_COMMITMENT, ALLOWLIST_ROOT, INITIAL_STATE);
        _executeIntent(policyId, 1, 0.4 ether);
        (
            uint256 pid,
            ,
            uint256 nonce,
            bytes32 pc,
            bytes32 root,
            bytes32 ih,
            bytes32 nul,
            bytes32 before_,
            bytes32 after_,
            uint256 nowTs,
            uint256[8] memory proof
        ) = _proofArgs();

        verifier.submitProof(pid, TOKEN, nonce, pc, root, ih, nul, before_, after_, nowTs, proof);

        assertEq(verifier.getCurrentSpendState(policyId, TOKEN), STATE_1);
        assertEq(verifier.getCurrentSpendState(policyId, NATIVE), INITIAL_STATE); // native untouched
    }

    // ---------------------------------------------------------------
    // ZKComplianceVerifier — view verifyProof (historical attestation)
    // ---------------------------------------------------------------

    function test_VerifyProofView_trueForValidAndFalseCases() public {
        _setupProofReady();
        (
            uint256 pid,
            address asset,
            uint256 nonce,
            bytes32 pc,
            bytes32 root,
            bytes32 ih,
            bytes32 nul,
            bytes32 before_,
            bytes32 after_,
            uint256 nowTs,
            uint256[8] memory proof
        ) = _proofArgs();

        assertTrue(verifier.verifyProof(pid, asset, nonce, pc, root, ih, nul, before_, after_, nowTs, proof));

        // Tampered commitment -> false (not revert).
        assertFalse(
            verifier.verifyProof(
                pid, asset, nonce, keccak256("wrong"), root, ih, nul, before_, after_, nowTs, proof
            )
        );

        // Unexecuted nonce -> false.
        assertFalse(
            verifier.verifyProof(pid, asset, 999, pc, root, ih, nul, before_, after_, nowTs, proof)
        );

        // Groth16 rejection -> false.
        groth16.setResult(false);
        assertFalse(verifier.verifyProof(pid, asset, nonce, pc, root, ih, nul, before_, after_, nowTs, proof));
        groth16.setResult(true);

        // After submission the historical proof still verifies on the view
        // path (state/nullifier are submit-path chaining concerns, D6).
        verifier.submitProof(pid, asset, nonce, pc, root, ih, nul, before_, after_, nowTs, proof);
        assertTrue(verifier.verifyProof(pid, asset, nonce, pc, root, ih, nul, before_, after_, nowTs, proof));
    }

    function test_SubmitProof_signalOrderLockedToSpecD5() public {
        _setupProofReady();
        (
            uint256 pid,
            address asset,
            uint256 nonce,
            bytes32 pc,
            bytes32 root,
            bytes32 ih,
            bytes32 nul,
            bytes32 before_,
            bytes32 after_,
            uint256 nowTs,
            uint256[8] memory proof
        ) = _proofArgs();

        // Locked order (D5): [policyCommitment, allowlistRoot, intentHashStruct,
        // nullifier, spendStateBefore, spendStateAfter, nowTs, asset, nonce]
        uint256[9] memory expected = [
            uint256(pc),
            uint256(root),
            uint256(ih),
            uint256(nul),
            uint256(before_),
            uint256(after_),
            nowTs,
            uint256(uint160(asset)),
            nonce
        ];

        // Wrong order (nowTs/nonce swapped) must fail. NOTE: memory-array
        // assignment aliases, so copy elementwise.
        uint256[9] memory wrong;
        for (uint256 i = 0; i < 9; ++i) wrong[i] = expected[i];
        (wrong[6], wrong[8]) = (wrong[8], wrong[6]);
        groth16.setExpectedSignals(wrong, true);
        vm.expectRevert(ZKComplianceVerifier.InvalidProof.selector);
        verifier.submitProof(pid, asset, nonce, pc, root, ih, nul, before_, after_, nowTs, proof);

        // Exact locked order passes.
        groth16.setExpectedSignals(expected, true);
        verifier.submitProof(pid, asset, nonce, pc, root, ih, nul, before_, after_, nowTs, proof);
        assertEq(verifier.getCurrentSpendState(policyId, NATIVE), STATE_1);
    }
}
