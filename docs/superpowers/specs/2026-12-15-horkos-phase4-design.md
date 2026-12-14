# Horkos Phase 4 Design — ZK Proof of Compliance (hosted-prover attestation layer)

**Status:** approach approved 2026-12-15 (hosted Circom/Groth16 prover), spec pending builder-check
**Author:** 0xBuilderAI
**Extends:** Phase 3 (`85d1198`), spec `docs/superpowers/specs/2026-12-15-horkos-phase3-design.md`, `docs/STRATEGY.md`

## 1. Intent and why

Phases 1–3 give Horkos public, anchored, third-party-verifiable compliance receipts —
but verifying means revealing the policy bounds and every amount/target to whoever
checks. Phase 4 adds the headline cryptographic layer: a **zero-knowledge proof that a
specific intent complied with a committed policy**, verifiable by anyone (onchain),
revealing neither the caps, the allowlist contents, nor beyond what the public signals
bind. This is the proprietary-IP layer of the product: the circuit and prover service
are trade secrets held in a separate private repo; the verifier contracts and client
SDK are open-core MIT (transparency where trust is needed, secrecy where value is).

Prior art positioning: Aperture (Solana, Circom, ~2,300 constraints, ~500ms prove),
Nulth (Stellar, depth-16 Poseidon allowlist, 9,402 constraints), ERC-8354 (proposal,
confidential verdicts bound to ERC-8004). Horkos Phase 4 differentiates as the
**EVM/Base, wallet-agnostic attestation layer joined to an already-shipping anchored
receipt pipeline** — proofs are attached to anchored receipts DAOs already trust,
not a standalone payments gadget.

## 2. Goals, non-goals, anti-goals

**Goals**
1. A Circom circuit proving single-intent policy compliance (caps, daily window,
   allowlist membership, expiry/deadline, nonce binding) over committed policy state.
2. Companion public contracts: commitment registry + Groth16 verifier with
   **spend-state chaining and nullifiers** (a prover cannot lie about cumulative spend).
3. TS client SDK (`zk.ts`): Poseidon commitments, proof request/submission, onchain
   and local verification helpers; dashboard "Verify ZK proof" panel.
4. Spike-gated stack choice: circuit scope is locked by measured constraints/proving
   time/verifier gas on Base Sepolia, not by preference.
5. Parallel productization track: deploy the Phase 3 stack to Base Sepolia; one design
   partner integration (DAO treasury or agent framework) — ZK without distribution dies.

**Non-goals**
- Execution gating by proof in Phase 4 (attestation first; the registry's existing
  signature+policy checks remain the settlement gate — proofs layer on top).
- ECDSA/secp256k1 verification inside the circuit (registry verifies agent signature
  at execution; circuit binds to the intent via its hash — see §5.1 spike decision).
- Batch-recursive proofs, cross-chain storage proofs (SP1/Risc0 territory, Phase 5),
  Noir client-side proving (revisit if browser proving becomes a requirement).
- Token launch, hosted multi-tenancy beyond the prover service interface.

**Anti-goals**
- Any proof mode whose daily-cap claim relies on prover honesty about prior spend.
- Publishing circuit/prover source to the public repo (verifier + vk + fixtures only).
- Requiring users to trust the prover/dashboard: verification must be possible
  onchain and locally from public artifacts alone.

## 3. Constraints

- Core `PolicyRegistry` unchanged. ZK lives in companion contracts + offchain prover,
  joined to Phase 3 by `policyId` and `intentHash` (from `IntentExecuted` events).
- Public repo: verifier contracts, ABIs, TS client, fixtures. Private repo
  (`horkos-prover`, local-only): circuit sources, ceremony materials, prover service.
  Generated verifier (`snarkjs` output) is copied into the public repo with provenance
  noted (circuit version hash in contract comment).
- Groth16 trusted setup: Hermez powers-of-tau (multi-party) + circuit-specific phase 2;
  ceremony transcript published; no single-contributor setup in production artifacts.
- Freshness: proofs bind a `nowTs` public signal; the verifier contract requires
  `block.timestamp - 300 <= nowTs <= block.timestamp` (300s window, spike-confirmed).
- All commits `0xBuilderAI <horkosprotocol@proton.me>`, no co-author trailers.

## 4. Approaches considered

- **A) Hosted Circom/Groth16 prover, attestation-layer proofs (CHOSEN).** ~350k gas
  onchain verify (Base benchmarks), ~0.5s-class proving for policy-sized circuits,
  prover = the business. Trades: trusted-setup ceremony; prover is a service to run.
- **B) Noir/UltraHonk client-side proving.** Fastest dev loop and browser proving, but
  ~2.4M gas verify (6–7×) per proof — wrong economics for per-intent settlement-layer
  attestation on Base. Revisit only for a browser-proving product surface.
- **C) SP1/Risc0 zkVM storage proofs.** Most general (proves actual EVM storage reads,
  cross-chain future), but Rust-heavy, slower proving, highest build cost for a
  policy-arithmetic problem that doesn't need full EVM semantics yet. Phase 5 candidate.

## 5. Components

### 5.1 Circuit (private repo) — spike first, then lock

Single-intent compliance circuit. **Public signals (names/order locked by spike):**
`policyCommitment`, `allowlistRoot`, `intentHash`, `nullifier`, `spendStateBefore`,
`spendStateAfter`, `nowTs`. **Private inputs:** caps (`capPerTx`, `capPerDay`), window
(`windowStart`, `spentBefore`), policy `expiry`, intent fields (amount/value, target,
nonce, deadline scalars), allowlist Merkle path/index (Poseidon, depth 8 = 256 leaves
for v1), salts for commitments/state.
**Assertions:** amount ≤ capPerTx; rolling-window logic (if `nowTs ≥ windowStart+86400`
then effective spent = 0 and new window = nowTs, else window unchanged) and
effectiveSpent + amount ≤ capPerDay; target ∈ allowlist; `nowTs ≤ expiry` and
`nowTs ≤ deadline`; `spendStateAfter` correctly transitions from `spendStateBefore`
(Poseidon over policyId, windowStart', spent', salt) — prover cannot understate spend;
`nullifier` = Poseidon(policyId, nonce, nullifierSalt) binds proof to one intent once.
**Intent binding (spike decision):** circuit recomputes the EIP-712 *struct hash*
(abi.encode of the 7 intent fields, Poseidon-free keccak gadget) as a public signal;
the verifier contract recomputes `intentHash = keccak256(0x1901 ‖ domainSeparator ‖
structHash)` and compares to the submitted `intentHash` — so the proof binds to the
exact signed intent without ECDSA-in-circuit. If keccak-in-circuit blows the constraint
budget, fall back to Poseidon intent commitments issued by the prover at request time
(spike reports both numbers; decision recorded in the plan).

### 5.2 Companion contracts (public repo)

- **`PolicyCommitmentRegistry`** — `registerCommitment(policyId, policyCommitment,
  allowlistRoot, initialSpendState)` owner-only (owner read from the core registry),
  one-shot per policy (`AlreadyRegistered`), emits `CommitmentRegistered`. Getters for
  the verifier/client. No core-registry change; a policy without registration simply
  has no ZK mode.
- **`ZKComplianceVerifier`** — generated Groth16 verifier (snarkjs output, provenance
  comment with circuit commit hash where the private repo records it) wrapped by:
  `submitProof(policyId, publicSignals, proof)` permissionless; checks commitment
  exists, `spendStateBefore == currentSpendState[policyId]`, nullifier unused,
  freshness window on `nowTs`, then Groth16-verifies; on success records nullifier,
  advances `currentSpendState`, emits `ProofVerified(policyId, intentHash, nullifier,
  spendStateAfter)`. Also a view `verifyProof(...)` passthrough for dashboards/eth_call.

### 5.3 TS prover client (`sdk/src/zk.ts`, public) + prover service (private)

- Poseidon hashing via `circomlibjs` (add dependency; must match circuit Poseidon
  exactly): `computePolicyCommitment(...)`, `computeAllowlistRoot(values, depth)`,
  `computeSpendState(...)`, `computeNullifier(...)` — all with Phase-4.0 test vectors
  shared with the circuit suite.
- `ProverClient` interface: `generateProof(request) → {proof, publicSignals}`.
  Public implementation: `HttpProverClient(baseUrl)` (hosted private service) and
  `LocalProverClient` stub that shells to a configured local prover binary if present
  (dev/CI path; absent binary = clear error, never a fake proof).
- `submitProof(walletClient, verifierAddress, policyId, proof, publicSignals)` and
  `verifyProofOnchain(publicClient, ...)` helpers; dashboard panel uses the onchain
  eth_call path (no browser WASM proving in v1).

### 5.4 Phase 4 parallel productization track

Deploy scripts for the full Phase 3 stack (registry, anchor, modules, commitments,
verifier) to Base Sepolia; dashboard env pointing at Sepolia; one design-partner
integration documented as an example (DAO treasury agent or framework plugin skeleton).
Audit is a Phase 4 exit criterion for mainnet, not for Sepolia.

## 6. Verification plan

- **Spike gate (before contract lock):** circuit compiles; report constraints, prove
  time (server-class CPU), proof size; deploy generated verifier to Base Sepolia and
  measure real verify gas. Proceed only if verify ≤ 500k gas and prove ≤ 2s.
- **Circuit tests:** valid proof per assertion family; one failing test per assertion
  (per-tx, daily, window-reset, allowlist, expiry, deadline, state transition,
  nullifier derivation, struct-hash binding).
- **Forge tests:** commitment registry (owner-only, one-shot, getters); verifier
  integration with a real fixture proof (valid submits + state advances; replay
  nullifier rejected; wrong stateBefore rejected; stale nowTs rejected; tampered
  public signal rejected).
- **TS tests:** commitment/root/state/nullifier vectors match circuit fixtures;
  client submit/verify helpers against Anvil-deployed verifier + fixture proof.
- **Anvil E2E (Phase 4 acceptance):** register commitment → generate proof with the
  local prover (private repo binary) for a real Phase-3 swap receipt → submit →
  `ProofVerified` + state advanced → second proof chained from new state succeeds →
  replay of first proof rejected.

## 7. Risks & mitigations

- **Keccak-in-circuit cost** blows constraint budget → spike measures first; fallback
  Poseidon intent commitments (documented trust delta) if needed.
- **Timestamp freshness races** (prove → submit delay) → 300s acceptance window;
  prover regenerates instead of erroring cryptically.
- **Daily-cap honesty** → spend-state chaining onchain (§5.2); a prover skipping a
  receipt breaks its own chain (next state mismatch), it cannot understate.
- **Ceremony/compromise risk** → multi-party powers-of-tau, published transcript,
  verifier contract immutability noted as trust assumption.
- **Prover centralization optics** → proofs are publicly verifiable without the prover;
  commitment registry is permissionless to use with any conforming prover (spec'd
  request/response format published even though the prover implementation is private).

## 8. Left to the builder

- Exact public-signal ordering (locked by spike output, then recorded in the plan).
- Poseidon library wiring (`circomlibjs` version pin) and test-vector format.
- Prover HTTP API request/response JSON shapes (client side only).
- Dashboard panel layout; Sepolia deploy script structure.
- Whether `nowTs` freshness window (default 300s above) needs chain-specific tuning.

## 9. Success criteria

1. Spike report in plan: constraints / prove time / Base Sepolia verify gas measured.
2. `forge test` green incl. commitment registry + verifier-with-real-fixture tests.
3. SDK typecheck + zk client tests green; dashboard builds with verify panel.
4. Anvil E2E (§6) green incl. chained second proof + replay rejection.
5. Phase 3 stack deployed to Base Sepolia (addresses recorded in README); docs updated;
   all commits `0xBuilderAI`, no trailers; circuit/prover sources absent from public repo
   (verified by file listing in the PR/commit summary).

## 10. Builder-check resolutions (D5–D10, 2026-12-15)

A fresh builder read this spec cold and raised six decision points. Rulings (binding on
the implementation plan; where they conflict with §5 text above, this section wins):

- **D5 — Amount & asset scope (from Q1).** The circuit proves ONE asset per commitment,
  keyed `(policyId, asset)` where `asset = address(0)` (native) or an ERC-20 address.
  Public signals become 9: `[policyCommitment, allowlistRoot, intentHashStruct,
  nullifier, spendStateBefore, spendStateAfter, nowTs, asset, nonce]`.
  `policyCommitment = Poseidon(capPerTx, capPerDay, expiry, asset, saltPolicy)`;
  `spendState = Poseidon(policyId, asset, windowStart, spent, saltState)`.
  Amount binding: native mode ⇒ amount == intent `value` field; token mode ⇒ calldata
  must be exactly `transfer` (68 bytes, amount word 2) or `transferFrom` (100 bytes,
  amount word 3) and the circuit recomputes `keccak256(calldata)` (calldata capped at
  256 bytes in v1; longer intents are not ZK-attestable in v1). **Swap selectors are
  Phase 4.1** (amount-word decoding only; path/output checks stay in SwapGuardModule).
  Selector-restriction/dangerous-selector rules and module vetoes are explicitly
  **outside** the attested claim. The §6 E2E becomes an ERC-20 transfer receipt.
- **D6 — Lifecycle (from Q2).** Attestation is **post-execution and voluntary-but-chained**:
  proofs are generated after `IntentExecuted`, submitted any time later; `nowTs` is the
  execution-time signal (prover-asserted, cross-checkable against the Phase-3 receipt's
  block timestamp — dashboard shows both). The verifier contract additionally requires
  the core nonce to be **used** (`usedNonce[policyId][nonce]`, new public signal) and does
  **not** check current revoked status (attests history; dashboard shows live status).
  Skipped receipts break the chain for that asset until D7 reset. Recovery = owner
  supersede (D8), never a hidden admin path.
- **D7 — Commitment↔core binding (from Q3).** Registration is **owner-attested** but the
  registry contract snapshots core `getPolicy` (caps, expiry, windowStart, spentInWindow,
  timestamp) into storage/events at registration for public comparison. Caps/expiry in
  the commitment opening CAN be checked against that snapshot by any third party
  (dashboard flags `owner-attested` vs `matches-core-snapshot`); `initialSpendState`
  truthfulness for token assets is owner-attested in v1 (native asset: contract snapshots
  core spent/window at registration). Marketing claim narrowed accordingly: ZK hides the
  allowlist set, amounts, and salts — core caps were always public.
- **D8 — Versioning (from Q5).** Commitments are **versioned per `(policyId, asset)`**:
  `registerCommitment` creates v1, `supersedeCommitment` (owner-only) creates vNext with a
  new initial spend state; nullifiers are shared across versions (never resettable);
  spend-state resets only via supersede (transparent event). Targets added to core later
  are unprovable until supersede; targets removed from core remain provable historically
  (attestation of past execution — see D6).
- **D9 — Custody & prover scope (from Q4).** **Local proving is the privacy path** and the
  Phase 4 deliverable tested end-to-end; salts/witnesses live with the owner/agent locally
  (SDK keystore file, documented loss = brick → D8 supersede recovery). `HttpProverClient`
  is interface-only in Phase 4 (documented as confidentiality-trusted convenience);
  operating a hosted prover is a Phase 4.1 business decision, not built now.
- **D10 — Ceremony & rotation (from Q6).** Sepolia verifier uses a **dev ceremony,
  explicitly throwaway** (contract comment + README label; never mainnet). Production MPC
  ceremony (participants, transcript, toxic-waste handling) is a Phase 4.1 gate before
  mainnet. Rotation = abandon-and-redeploy accepted for v1; spend-state/nullifier
  carryover happens via D8 supersede on the new verifier referencing the old verifier's
  final state (public getter), no in-contract indirection now.
