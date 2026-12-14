# Horkos Phase 4 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship ZK Proof of Compliance v1: private Circom circuit + hosted-prover spike, public commitment/verifier contracts, TS prover client, dashboard verification panel, Sepolia deploy scripts — proven end-to-end on Anvil.

**Architecture:** Spec `docs/superpowers/specs/2026-12-15-horkos-phase4-design.md` is binding. Circuit/prover live in a *separate private local repo* (`/Users/bharath/horkos-prover`, never pushed here); this repo receives only the generated Groth16 verifier contract, verification key, and proof fixtures. Parallel workstreams with locked interfaces below (user-directed swarm; disjoint file scopes).

**Tech Stack:** Circom 2 + snarkjs/rapidsnark (private), Solidity 0.8.24 + Foundry, TypeScript + viem + circomlibjs (Poseidon), React+Vite dashboard.

## Global Constraints

- Core `PolicyRegistry` unchanged. ZK in companion contracts + offchain prover only.
- **IP boundary:** circuit sources, ceremony secrets, prover service code MUST NOT be committed to this public repo. Only generated verifier contract + `verification_key.json` + proof fixtures land here, with provenance comment.
- All commits `0xBuilderAI <horkosprotocol@proton.me>`; **no co-author/Claude trailers** (user instruction, overrides default attribution).
- Fail-closed: stale proofs, wrong spend state, replayed nullifiers, unregistered policies all reject.
- Poseidon commitments are the cross-language contract: TS (`circomlibjs` buildPoseidon) and circuit (`circomlib` Poseidon templates) must agree bit-for-bit; shared test vectors are the proof.
- Field-element discipline: every bigint passed into Poseidon/circuit inputs must be < BN254 prime; client validates and throws otherwise.

## Review Focus

- Prover understates cumulative spend (daily-cap lie) — spend-state chaining must make the next proof fail; test in Task 4.
- Replay of a valid proof/nullifier — Task 2 + Task 4 tests.
- Stale proof (old `nowTs`) accepted — Task 2 freshness test.
- TS commitment ≠ circuit commitment (silent false proofs) — shared vectors, Tasks 1+3.
- Generated verifier swapped for mock/placeholder in production wiring — Task 4 integration must prove the *real* generated verifier verifies the fixture, and grep-verify no MockGroth16Verifier remains in deploy path.

---

### Task 1: Circuit spike (private repo, gates signal order)

**Files (in `/Users/bharath/horkos-prover`, initialized fresh by this task):**
- Create: `circuits/compliance.circom`, `inputs/test-vector.json`, `scripts/prove.mjs`, `README.md` (spike report: constraints, prove ms, decisions)
- Copy into public worktree: `contracts/src/zk/GeneratedGroth16Verifier.sol`, `contracts/test/fixtures/zk-test-vector.json` (witness inputs + proof + public signals for the canonical vector)

**Interfaces:**
- Produces (LOCKED for Tasks 2–3): public signal order —
  `0 policyCommitment, 1 allowlistRoot, 2 intentHashStruct, 3 nullifier, 4 spendStateBefore, 5 spendStateAfter, 6 nowTs, 7 asset, 8 nonce` (9 signals, spec §10/D5)
  (if spike fallback changes intent binding, order/names change ONLY via spike report + controller ruling recorded in ledger before Tasks 2–3 integrate).
- Scope (D5): native + ERC20 `transfer`/`transferFrom` only; calldata ≤256 bytes recomputed (keccak) in-circuit; swap selectors Phase 4.1.
- Commitment formulas (both variants): `policyCommitment = Poseidon(capPerTx, capPerDay, expiry, asset, saltPolicy)`;
  `allowlistRoot` = depth-8 binary Poseidon tree, leaf = Poseidon(addressField), pair = Poseidon(left, right) by index (NOT sorted), empty subtree hashes precomputed;
  `spendState = Poseidon(policyId, asset, windowStart, spent, saltState)`;
  `nullifier = Poseidon(policyId, nonce, nullifierSalt)`.
- Circuit asserts spec §5.1 list incl. window-reset transition producing `spendStateAfter`.

- [ ] **Step 1:** Scaffold private repo (circom, circomlib, snarkjs; rapidsnark if installable in reasonable time, else snarkjs WASM with timings labeled as such). Dev-only powers-of-tau (label `DEV SETUP — NOT PRODUCTION` in report).
- [ ] **Step 2:** Implement circuit variant A (keccak struct-hash in-circuit via circomlib keccak256 over the 224-byte abi.encode). Measure constraints. If > 25,000 constraints or prove > 5s, implement variant B (Poseidon intent commitment) and report both; controller picks.
- [ ] **Step 3:** Generate proof for canonical test vector (fixed values in test-vector.json); verify locally (snarkjs) PASS; record prove ms + constraints in SPIKE-REPORT.
- [ ] **Step 4:** Deploy generated verifier to Anvil (`forge create`), call verifyProof with fixture via cast/viem script, record gas used. Copy artifacts into public worktree paths above. Commit public-worktree artifacts only (`git add contracts/src/zk contracts/test/fixtures`) — private repo gets its own local commit, never pushed anywhere.
- [ ] **Step 5: Commit (public artifacts)** `git commit -m "feat: generated Groth16 verifier + ZK test fixture from circuit spike"` (no trailers).

### Task 2: Public contracts — commitment registry + ZK verifier wrapper

**Files:**
- Create: `contracts/src/zk/PolicyCommitmentRegistry.sol`, `contracts/src/zk/ZKComplianceVerifier.sol`, `contracts/test/ZKCompliance.t.sol` (MockGroth16Verifier stub allowed ONLY in tests)

**Interfaces:**
- Consumes: Task 1 generated verifier at `contracts/src/zk/GeneratedGroth16Verifier.sol` (integrator swaps real/mock at integration; wrapper must depend only on an `IGroth16Verifier` interface with `verifyProof(uint[2],uint[2][2],uint[2],uint[7])`).
- Produces:
  - `PolicyCommitmentRegistry.registerCommitment(policyId, asset, policyCommitment, allowlistRoot, initialSpendState)` owner-only via registry `getPolicy` (pattern from ERC20SpendModule), keyed `(policyId, asset)`, snapshots core caps/expiry/windowStart/spentInWindow/block.timestamp into storage at registration (D7); `supersedeCommitment(policyId, asset, newCommitment, newAllowlistRoot, newInitialSpendState)` owner-only creates next version (D8; nullifiers shared across versions in verifier); `getCommitment(policyId, asset) → (bytes32 policyCommitment, bytes32 allowlistRoot, bytes32 initialSpendState, bool registered, uint256 version, uint256 snapMaxPerTx, uint256 snapMaxPerDay, uint256 snapExpiry, uint256 snapWindowStart, uint256 snapSpent, uint256 snapTimestamp)`; events `CommitmentRegistered`, `CommitmentSuperseded`.
  - `ZKComplianceVerifier(registry, commitments, groth16Verifier)` immutable wiring; `submitProof(policyId, asset, nonce, policyCommitment, allowlistRoot, intentHash, nullifier, spendStateBefore, spendStateAfter, nowTs, proofA, proofB, proofC)` permissionless: checks registered commitment match for (policyId,asset) current version, current state (init = registered initial when unset) for that asset, nullifier unused, core `usedNonce[policyId][nonce]` is true (D6 post-execution attestation; no revoked check, no freshness rejection — nowTs is execution time circuit-checked vs expiry/deadline), calls `verifyProof` with 9 signals assembled in Task 1 order in ONE internal `_signals()` helper; updates that asset's state, marks nullifier, emits `ProofVerified(policyId, asset, intentHash, nullifier, spendStateAfter)`; errors: `NotRegistered, CommitmentMismatch, StateMismatch, NullifierUsed, NonceNotExecuted, InvalidProof`.
  - View passthrough `verifyProof(...)` same args → bool (for dashboards/eth_call).

- [ ] **Step 1:** Failing tests first (registry owner-only/one-shot; wrapper with mock verifier: happy path advances state, replay rejected, wrong state rejected, stale rejected, commitment mismatch rejected).
- [ ] **Step 2:** Implement both contracts. `_signals()` isolated with a comment `// SIGNAL ORDER — MUST MATCH CIRCUIT main()`.
- [ ] **Step 3:** `forge test` from `contracts/` all green. Commit `feat: commitment registry + ZK compliance verifier wrapper`.

### Task 3: TS ZK client (`sdk/src/zk.ts`)

**Files:**
- Create: `sdk/src/zk.ts`, `sdk/src/circomlibjs.d.ts` (minimal module shim), `sdk/test/zk.ts`
- Modify: `sdk/src/abi.ts` (commitment registry + ZK verifier ABIs), `sdk/src/index.ts`, `sdk/package.json` (+`circomlibjs` dep, `test:zk` script)

**Interfaces:**
- Consumes: commitment formulas + signal order from Global Constraints / Task 1 report (read `/Users/bharath/horkos-prover/SPIKE-REPORT.md` if present in your worktree FS, else formulas in plan header).
- Produces:
  - `computePolicyCommitment({capPerTx, capPerDay, expiry, saltPolicy}): Promise<Hex>` (bigints)
  - `computeAllowlistRoot(addresses: Address[], depth?: 8): Promise<Hex>` (indexed Poseidon tree, zero-subtree defaults)
  - `computeSpendState({policyId, windowStart, spent, saltState}): Promise<Hex>`
  - `computeNullifier({policyId, nonce, nullifierSalt}): Promise<Hex>`
  - `intentStructHash(intent: Intent): Hex` (viem `encodeAbiParameters` over the 7-field struct + keccak256 — no domain separator; matches circuit variant A)
  - `ProverClient` interface `generateProof(req: ProofRequest): Promise<{proof: Groth16Proof; publicSignals: string[]}>`; `HttpProverClient(baseUrl)`; `LocalProverClient(binaryPath)` (spawns local prover binary if executable exists, else throws `ProverUnavailableError` — never fabricates)
  - `ProofRequest {policy: {...private fields}, intent: {...}, allowlistPath: {index: number; siblings: Hex[]}, nowTs: number}`
  - `submitProof({walletClient, verifierAddress, policyId, proof, publicSignals}): Promise<Hex>`, `verifyProofOnchain({publicClient, verifierAddress, ...sameArgs}): Promise<boolean>`
  - `Groth16Proof {a: [Hex,Hex]; b: [[Hex,Hex],[Hex,Hex]]; c: [Hex,Hex]}` (decimal-string field elements also accepted by submit helper — normalize inside)

- [ ] **Step 1:** Failing tests: commitment/root/state/nullifier vectors (compute expected via circomlibjs independently in-test), range validation (≥ prime throws), struct-hash vs a Forge-computed vector if Task 1 fixture present else viem recomputation, client submit/verify against a mock verifier ABI target using a fake prover client.
- [ ] **Step 2:** Implement. `npm run typecheck && npm run test:zk` green.
- [ ] **Step 3:** Commit `feat: TS ZK client — Poseidon commitments, prover client, proof submission`.

### Task 4: Dashboard ZK panel + integration (integrator)

**Files:**
- Modify: `dashboard/src/App.tsx`, `dashboard/src/lib/verify.ts` (add `verifyZkProofOnchain` helper via viem readContract against wrapper view)
- Create: `sdk/examples/phase4-e2e.ts`; Modify: `contracts/script/DeployPhase3.s.sol`, `contracts/script/DeployPhase4.s.sol` (new), `README.md`

**Interfaces:**
- Consumes: Tasks 1–3 outputs; deploy scripts use `vm.startBroadcast()` no-arg pattern (Anvil unlocked + Sepolia `--sender` compatible), `DeployPhase4` takes `GENERATED_VERIFIER_ADDRESS` env or deploys generated verifier itself from `contracts/src/zk/GeneratedGroth16Verifier.sol`.

- [ ] **Step 1:** Deploy scripts compile (`forge build`); run `DeployPhase3` against Anvil with `--unlocked --from <anvil0>` sender pattern as documented in script header.
- [ ] **Step 2:** Dashboard panel: paste/load proof JSON `{policyId, policyCommitment, allowlistRoot, intentHash, nullifier, spendStateBefore, spendStateAfter, nowTs, proof:{a,b,c}}` → onchain view verify → Valid/Invalid + state info; tampered proof shows Invalid.
- [ ] **Step 3:** Anvil E2E: register commitment from a Task-3-computed vector → local prover (private repo binary/script) generates proof for a Phase-3 swap receipt → submit → state advances → chained second proof succeeds → replay first proof reverts → dashboard verify function returns true for same args.
- [ ] **Step 4:** Replace any mock verifier in deploy path with generated; grep `MockGroth16Verifier` absent from `contracts/src` + `contracts/script`. README Phase 4 section + Sepolia address placeholders. Commit `feat: Phase 4 integration — ZK panel, deploy scripts, E2E`; push after controller review.

## Self-review (done at plan write)

- Spec coverage: §5.1→Task 1, §5.2→Task 2, §5.3→Task 3, §5.4→Task 4, §5.5→Tasks 2/4, §6→each task's tests + Task 4 E2E, §9→Task 4. D1–D4 carry over unchanged.
- Cross-task interfaces locked: signal order, commitment formulas, `submitProof` args, `ReceiptExport` (Phase 3), proof JSON shape (Task 4 dashboard ↔ Task 3 client).
- Parallel safety: Tasks 1(private)/2/3/4-prep touch disjoint files; Task 4 is the only integrator. Ruling: swarm parallelism per user instruction (Phase 3 precedent), with per-task review at integration.
