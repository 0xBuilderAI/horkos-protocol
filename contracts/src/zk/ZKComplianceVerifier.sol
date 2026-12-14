// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PolicyCommitmentRegistry} from "./PolicyCommitmentRegistry.sol";

/// @dev Groth16 verifier interface. The generated verifier (snarkjs output
///      from the Phase 4 circuit spike, copied in by the integrator) must
///      implement exactly this signature; this wrapper depends on nothing
///      else from it. NOTE: no generated verifier is imported here on
///      purpose — the spike workstream lands it in parallel and the
///      integrator wires its address into the constructor below.
interface IGroth16Verifier {
    function verifyProof(
        uint256[2] memory a,
        uint256[2][2] memory b,
        uint256[2] memory c,
        uint256[9] memory pubSignals
    ) external view returns (bool);
}

/// @dev Minimal core-registry view: `usedNonce` is the D6 post-execution
///      attestation binding (the core registry itself is unchanged).
interface IPolicyRegistryView {
    function usedNonce(uint256 policyId, uint256 nonce) external view returns (bool);
}

/// @title ZKComplianceVerifier — Horkos Phase 4: ZK proof-of-compliance wrapper.
/// @notice Permissionless submission of Groth16 compliance proofs against the
///         commitments in PolicyCommitmentRegistry (spec §5.2, D5/D6/D8).
/// @dev TRUST / SEMANTICS (read before modifying):
///      - D6 (lifecycle): attestation is POST-EXECUTION. A proof is only
///        accepted if the core nonce was actually executed
///        (`usedNonce[policyId][nonce] == true`). This contract does NOT
///        check revoked status (it attests history; live status is the
///        dashboard's job) and does NOT reject stale `nowTs` — `nowTs` is
///        the execution-time public signal the circuit checks against
///        policy expiry / intent deadline, cross-checkable against the
///        Phase-3 receipt's block timestamp.
///      - Spend-state chaining: proofs for one (policyId, asset) must chain
///        — `spendStateBefore` must equal the current state (the registered
///        initial state when unset), and on success the current state
///        advances to `spendStateAfter`. A prover that understates cumulative
///        spend breaks its own chain: its next proof fails StateMismatch.
///      - Nullifiers are recorded here, forever, across commitment versions
///        (D8): superseding a commitment resets spend state but can NEVER
///        resurrect a spent nullifier, so no proof can be replayed.
///      - Fail-closed: unregistered (policyId, asset), commitment/root
///        mismatch, wrong spend state, reused nullifier, unexecuted nonce
///        and invalid Groth16 proofs all revert.
///      - The view `verifyProof` is the historical-attestation passthrough
///        for dashboards/eth_call: it checks registration, commitment/root
///        match, executed nonce and the Groth16 proof, but deliberately not
///        spend-state chaining or nullifier reuse (those are submit-path
///        concerns) — so an already-submitted proof still verifies as
///        "was valid" after the fact.
///      - Implementation note: the scalar arguments are the flat list
///        locked by the plan, bundled into a memory struct internally.
///        The Groth16 proof (a, b, c) travels as ONE flattened
///        `uint256[8]`: [a0, a1, b00, b01, b10, b11, c0, c1]. Three separate
///        array parameters on a 13-argument external function overflow
///        solc's legacy ABI decoder (stack-too-deep in generated Yul,
///        reproduced in isolation during development); the flattened form
///        compiles under the repo's unchanged legacy codegen settings and
///        is reconstructed to (a, b, c) before the IGroth16Verifier call.
///        Integrators flattening a structured Groth16Proof do so in the
///        order above.
contract ZKComplianceVerifier {
    error ZeroAddress();
    error NotRegistered(uint256 policyId, address asset);
    error CommitmentMismatch(uint256 policyId, address asset);
    error StateMismatch(uint256 policyId, address asset);
    error NullifierUsed(bytes32 nullifier);
    error NonceNotExecuted(uint256 policyId, uint256 nonce);
    error InvalidProof();

    event ProofVerified(
        uint256 indexed policyId,
        address indexed asset,
        bytes32 intentHash,
        bytes32 nullifier,
        bytes32 spendStateAfter
    );

    address public immutable registry; // core PolicyRegistry
    PolicyCommitmentRegistry public immutable commitments;
    IGroth16Verifier public immutable groth16Verifier;

    // Current spend-state head per (policyId, asset); bytes32(0) = unset,
    // in which case the registered initialSpendState is the effective head.
    mapping(uint256 policyId => mapping(address asset => bytes32)) public currentSpendState;
    // Every accepted nullifier, across all commitment versions (D8).
    mapping(bytes32 nullifier => bool) public usedNullifier;

    /// @dev Scalar inputs only; the flattened proof travels as a separate
    ///      param to internals (nesting uint256[2][2] in a memory struct
    ///      makes solc's copy codegen exceed the stack limit).
    struct ProofInput {
        uint256 policyId;
        address asset;
        uint256 nonce;
        bytes32 policyCommitment;
        bytes32 allowlistRoot;
        bytes32 intentHash;
        bytes32 nullifier;
        bytes32 spendStateBefore;
        bytes32 spendStateAfter;
        uint256 nowTs;
    }

    constructor(address registry_, address commitments_, address groth16Verifier_) {
        if (registry_ == address(0) || commitments_ == address(0) || groth16Verifier_ == address(0)) {
            revert ZeroAddress();
        }
        registry = registry_;
        commitments = PolicyCommitmentRegistry(commitments_);
        groth16Verifier = IGroth16Verifier(groth16Verifier_);
    }

    /// @notice Submit a compliance proof for an already-executed intent.
    ///         Permissionless: anyone may relay a proof; acceptance depends
    ///         only on the checks below, never on msg.sender.
    /// @param intentHash The circuit's intentHashStruct public signal
    ///        (keccak struct hash of the executed intent, recomputed
    ///        in-circuit — spec §5.1/D5), echoed in ProofVerified so the
    ///        attestation joins to the core IntentExecuted event by hash.
    function submitProof(
        uint256 policyId,
        address asset,
        uint256 nonce,
        bytes32 policyCommitment,
        bytes32 allowlistRoot,
        bytes32 intentHash,
        bytes32 nullifier,
        bytes32 spendStateBefore,
        bytes32 spendStateAfter,
        uint256 nowTs,
        uint256[8] calldata proof
    ) external {
        ProofInput memory input;
        input.policyId = policyId;
        input.asset = asset;
        input.nonce = nonce;
        input.policyCommitment = policyCommitment;
        input.allowlistRoot = allowlistRoot;
        input.intentHash = intentHash;
        input.nullifier = nullifier;
        input.spendStateBefore = spendStateBefore;
        input.spendStateAfter = spendStateAfter;
        input.nowTs = nowTs;
        _submitProof(input, proof);
    }

    /// @notice View passthrough for dashboards/eth_call: true iff the proof
    ///         attests an executed intent under the currently registered
    ///         commitment. Returns false on any mismatch. Does not check
    ///         spend-state chaining or nullifier reuse.
    function verifyProof(
        uint256 policyId,
        address asset,
        uint256 nonce,
        bytes32 policyCommitment,
        bytes32 allowlistRoot,
        bytes32 intentHash,
        bytes32 nullifier,
        bytes32 spendStateBefore,
        bytes32 spendStateAfter,
        uint256 nowTs,
        uint256[8] calldata proof
    ) external view returns (bool) {
        ProofInput memory input;
        input.policyId = policyId;
        input.asset = asset;
        input.nonce = nonce;
        input.policyCommitment = policyCommitment;
        input.allowlistRoot = allowlistRoot;
        input.intentHash = intentHash;
        input.nullifier = nullifier;
        input.spendStateBefore = spendStateBefore;
        input.spendStateAfter = spendStateAfter;
        input.nowTs = nowTs;
        return _verifyProofView(input, proof);
    }

    /// @notice Effective spend-state head for (policyId, asset): the last
    ///         accepted spendStateAfter, or the registered initial state
    ///         when no proof has been accepted yet. bytes32(0) if the
    ///         (policyId, asset) pair was never registered.
    function getCurrentSpendState(uint256 policyId, address asset) external view returns (bytes32) {
        bytes32 current = currentSpendState[policyId][asset];
        if (current != bytes32(0)) return current;
        (,, bytes32 initialSpendState, bool registered,,,,,,,) = commitments.getCommitment(policyId, asset);
        return registered ? initialSpendState : bytes32(0);
    }

    // --------------------------------------------------------------- internals

    function _submitProof(ProofInput memory input, uint256[8] calldata proof) internal {
        (uint8 status, bytes32 initialSpendState) =
            _commitmentStatus(input.policyId, input.asset, input.policyCommitment, input.allowlistRoot);
        if (status == 0) revert NotRegistered(input.policyId, input.asset);
        if (status == 1) revert CommitmentMismatch(input.policyId, input.asset);

        bytes32 current = currentSpendState[input.policyId][input.asset];
        if (current == bytes32(0)) current = initialSpendState;
        if (input.spendStateBefore != current) revert StateMismatch(input.policyId, input.asset);

        if (usedNullifier[input.nullifier]) revert NullifierUsed(input.nullifier);

        // D6: post-execution attestation — the nonce must have been executed
        // by the core registry. No revoked check, no freshness rejection.
        if (!IPolicyRegistryView(registry).usedNonce(input.policyId, input.nonce)) {
            revert NonceNotExecuted(input.policyId, input.nonce);
        }

        if (!_groth16Verify(proof, _signals(input))) {
            revert InvalidProof();
        }

        currentSpendState[input.policyId][input.asset] = input.spendStateAfter;
        usedNullifier[input.nullifier] = true;

        emit ProofVerified(
            input.policyId, input.asset, input.intentHash, input.nullifier, input.spendStateAfter
        );
    }

    function _verifyProofView(ProofInput memory input, uint256[8] calldata proof)
        internal
        view
        returns (bool)
    {
        (uint8 status,) =
            _commitmentStatus(input.policyId, input.asset, input.policyCommitment, input.allowlistRoot);
        if (status != 2) return false;
        if (!IPolicyRegistryView(registry).usedNonce(input.policyId, input.nonce)) return false;
        return _groth16Verify(proof, _signals(input));
    }

    /// @dev Resolve the current commitment for (policyId, asset) and grade
    ///      the submitted commitment/root against it: status 0 = unregistered,
    ///      1 = mismatch, 2 = ok (plus the registered initial spend state).
    ///      Callers decide how to surface it (revert vs false). Kept to two
    ///      returns so the 13-parameter entry points stay stack-friendly.
    function _commitmentStatus(
        uint256 policyId,
        address asset,
        bytes32 policyCommitment,
        bytes32 allowlistRoot
    ) internal view returns (uint8 status, bytes32 initialSpendState) {
        bytes32 registeredCommitment;
        bytes32 registeredRoot;
        bool registered;
        (registeredCommitment, registeredRoot, initialSpendState, registered,,,,,,,) =
            commitments.getCommitment(policyId, asset);
        if (!registered) return (0, initialSpendState);
        if (policyCommitment != registeredCommitment || allowlistRoot != registeredRoot) {
            return (1, initialSpendState);
        }
        return (2, initialSpendState);
    }

    /// @dev Unflatten [a0, a1, b00, b01, b10, b11, c0, c1] and call the
    ///      generated verifier through its locked 4-argument interface.
    ///      try/catch so a generated-verifier revert on malformed points
    ///      surfaces as `false` (submit path converts to InvalidProof).
    function _groth16Verify(uint256[8] calldata proof, uint256[9] memory pubSignals)
        internal
        view
        returns (bool)
    {
        uint256[2] memory a = [proof[0], proof[1]];
        uint256[2][2] memory b = [[proof[2], proof[3]], [proof[4], proof[5]]];
        uint256[2] memory c = [proof[6], proof[7]];
        try groth16Verifier.verifyProof(a, b, c, pubSignals) returns (bool ok) {
            return ok;
        } catch {
            return false;
        }
    }

    // SIGNAL ORDER — MUST MATCH CIRCUIT main().
    // [policyCommitment, allowlistRoot, intentHashStruct, nullifier,
    //  spendStateBefore, spendStateAfter, nowTs, asset, nonce]  (D5, 9 signals)
    function _signals(ProofInput memory input) internal pure returns (uint256[9] memory signals) {
        signals[0] = uint256(input.policyCommitment);
        signals[1] = uint256(input.allowlistRoot);
        signals[2] = uint256(input.intentHash);
        signals[3] = uint256(input.nullifier);
        signals[4] = uint256(input.spendStateBefore);
        signals[5] = uint256(input.spendStateAfter);
        signals[6] = input.nowTs;
        signals[7] = uint256(uint160(input.asset));
        signals[8] = input.nonce;
    }
}
