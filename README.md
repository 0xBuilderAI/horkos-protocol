# Horkos Protocol — Verifiable Agent Intent Protocol

Decentralized middleware letting an AI agent execute on-chain calls against an
**immutable, user-defined policy** — the agent holds only a scoped session key
and never the owner's master key or funds. Target: Base Sepolia (chain 84532).

**Status (Phases 1–6):** core registry, ERC-20/swap/strategy modules, anchored
receipt pipeline, tabbed dashboard (policy wizard, fleet view, receipt explorer,
ZK verify), and ZK compliance proofs (Circom/Groth16, private prover) are built
and tested (79 Forge tests + SDK/dashboard suites, CI green). Contracts are
Sepolia-ready via `DeployPhase3/4/5` scripts but **not yet deployed**; the ZK
verifier uses a dev ceremony (testnet only) and no external audit has been
completed yet — see `docs/STRATEGY.md` and `SECURITY.md`.

```
sdk/src/agent-sdk.ts   signs an EIP-712 Intent with the session key (no raw tx)
        │  SignedIntent JSON
        ▼
sdk/src/verifier.ts    permissionless: recovers signer, reads policy on-chain,
        │              re-checks all rules, simulates validateIntent,
        │              emits ProofOfCompliance (ZK ProofProvider: local/hosted prover, Phase 4)
        ▼  (relayer)
contracts/src/PolicyRegistry.sol   source of truth: re-validates EVERYTHING
                                   atomically, charges the 24h window, burns
                                   the nonce, then calls the target.
contracts/src/interfaces/IPolicyModule.sol   ERC-7579-style veto-only hooks
```

## Security invariants (Phase 1)

- **No admin, no proxy, no pause, no backdoor.** The registry contract has no
  owner. Limits are immutable after creation; changing them = revoke + create
  (auditable, owner-signed). Policies are revocable one-way by their owner.
- **Segregated funds.** Each policy has its own balance in the registry,
  funded only by its owner (`deposit`), withdrawable only by its owner.
- **Checks–Effects–Interactions + non-reentrant.** Nonce burned and daily
  window charged *before* the external call; a failing target reverts the
  whole tx (nonce not burned, retry possible with new calldata).
- **Replay-proof.** EIP-712 domain binds chain + registry; the struct hash
  binds `policyId`; nonces are single-use per policy; signatures are
  malleability-checked (`s ≤ n/2`, `v ∈ {27,28}`).
- **`approve`-class selectors blocked by default** (value=0 loophole that
  bypasses spend limits), unless the owner enables a per-target selector
  allowlist — an explicit, event-logged opt-in.
- **Decimals-safe.** All limits/values are smallest-unit integers (wei).
  SDK `toSmallestUnit("1.5", 6)` converts human strings exactly and rejects
  JS floats and over-precise fractions instead of truncating.
- **Modules can only veto.** `IPolicyModule` hooks run before execution and
  can reject; they can never loosen core rules, and only a policy's own
  owner can attach one (max 8/policy, bounded gas).

Known limits (documented, not hidden): core execution moves native ETH;
ERC-20 and swap amounts are enforced by modules (Phase 2/5). The 24h limit is
a window anchored at first spend (reset 24h later), not a sliding checkpoint
queue. ZK proofs cover native + ERC-20 transfers and ETH-in swaps (token-in
swaps over 256 bytes of calldata are Phase 5.1); the verifier uses a dev
ceremony (testnet only). Formal audit + production MPC ceremony are required
before any mainnet value.

## 0. Pseudonymous git identity (repo-local only)

```bash
cd horkos-protocol
git init
git config user.name "0xBuilderAI"                      # local, not --global
git config user.email "horkosprotocol@proton.me"     # burner; edit README before pushing
```

## 1. Initialize (what was actually run / equivalents)

Foundry was installed via Homebrew (`brew install foundry`, v1.10.1) — the
`curl | bash` installer from foundry.paradigm.xyz is an alternative if you
prefer `foundryup`. The layout below matches `forge init` output, created
manually so every file is reviewable here:

```bash
mkdir -p horkos-protocol/contracts horkos-protocol/sdk && cd horkos-protocol
# contracts/ : foundry.toml, src/, test/, script/   (this repo)
# sdk/       : package.json, tsconfig.json, src/, examples/
# contracts/lib/forge-std contains a *vendored minimal shim* (only the
# cheatcodes/assertions these tests use) so the repo builds with zero
# external Solidity deps. Before audit/mainnet, replace it with the real,
# pinned library:  rm -rf contracts/lib/forge-std && cd contracts && forge install foundry-rs/forge-std@v1.9.5
cd ../sdk && npm install                             # viem + typescript + tsx
```

## 2. Test contracts

```bash
cd contracts
forge build
forge test -vvv
# Required coverage: expired policy rejected, daily limit rejected,
# unapproved target rejected — plus happy-path execution, replay,
# wrong signer, per-tx limit, approve-selector block/opt-in, module veto,
# and 24h window reset. (test/PolicyRegistry.t.sol)
```

## 3. Deploy to Base Sepolia

```bash
# Get testnet ETH from the Base Sepolia faucet first.
cd contracts
cp ../sdk/.env.example .env   # set PRIVATE_KEY (deployer only, retains NO rights), ETHERSCAN_API_KEY
set -a; source .env; set +a

forge script script/Deploy.s.sol:Deploy \
  --rpc-url https://sepolia.base.org \
  --broadcast --verify -vvvv
# -> prints PolicyRegistry address; verify at https://sepolia.basescan.org/address/<addr>
```

Create + fund a policy (owner key, via cast or a small script):

```bash
AGENT=0xYourSessionKeyAddress \
OWNER_KEY=0xYourOwnerKey \
REGISTRY=0xDeployedRegistry \
TARGET=0xAllowlistedTarget \
cast send $REGISTRY "createPolicy(address,uint256,uint256,address[],uint256)" \
  $AGENT 100000000000000000 150000000000000000 "[$TARGET]" \
  $(($(date +%s) + 2592000)) --private-key $OWNER_KEY --rpc-url https://sepolia.base.org

cast send $REGISTRY "deposit(uint256)" 1 --value 1ether \
  --private-key $OWNER_KEY --rpc-url https://sepolia.base.org
# policyId returned in the PolicyCreated event (first policy = 1).
```

## 4. Run the SDK demo (sign + verify, no funds move)

```bash
cd sdk && cp .env.example .env   # fill session key (agent == policy agent),
                                  # registry, policyId, allowlisted target
npm install && npm run typecheck && npm run demo
```

Expected: a `SignedIntent`, then `ProofOfCompliance { valid: true, proof: { type: "noop-mvp", ... } }`.
To execute for real, a relayer with testnet ETH calls
`verifyAndExecuteIntent(intent, signature)` — anyone may relay; the agent's
signature, not the relayer, authorizes the spend.

## 5. Local end-to-end test (Anvil — proves TS ↔ Solidity EIP-712 agree)

```bash
anvil   # in another terminal; account #0 = owner/relayer, #1 = agent session key (TEST KEYS ONLY)
cd contracts
PRIVATE_KEY=0x<anvil-account-0-private-key-printed-at-anvil-startup> \
  forge script script/Deploy.s.sol:Deploy --rpc-url http://127.0.0.1:8545 --broadcast
# createPolicy(agent=0x7099...79C8, limits…, [target], expiry) + deposit(1) via cast (see §3 commands)
cd ../sdk
HORKOS_REGISTRY_ADDRESS=0x<deployed> HORKOS_TARGET_CONTRACT=0x<target> \
AGENT_SESSION_PRIVATE_KEY=0x<anvil-account-1-private-key-printed-at-anvil-startup> \
RELAYER_PRIVATE_KEY=0x<anvil-account-0-private-key-printed-at-anvil-startup> \
  npx tsx examples/local-e2e.ts
# -> "valid: true", all 15 checks pass, target balance +0.1 ETH, "E2E OK"
```

## Phase 2 — evidence layer + ERC-20 enforcement

Research conclusion (see `docs/STRATEGY.md`): limit enforcement is being commoditized by
ERC-7710 caveat enforcers and wallet policy engines, so Horkos' moat is **portable proof**:
anchored compliance receipts + reputation history no single vendor controls.

- **`contracts/src/modules/ERC20SpendModule.sol`** — per-token per-tx/per-day caps decoded
  from calldata in smallest units (closes the `value == 0` transfer loophole); records spend
  via the new calldata-aware post-hook (`IPolicyModuleWithCalldata`).
- **`contracts/src/ComplianceAnchor.sol`** — permissionless anchoring of Merkle roots over
  receipt batches; anyone can verify inclusion onchain.
- **`sdk/src/receipts.ts`** — canonical receipt hashing, Merkle trees/proofs matching the
  anchor, batch anchoring helper, transparent agent compliance scoring v1.
  Test: `cd sdk && npm run test:receipts`.
- Tests: `forge test` (17 tests: registry 10, ERC20 module 4, anchor 3).

Phase 3 (next): Noir ZK Proof of Compliance over policy commitments (see STRATEGY.md §4);
the proprietary prover + scoring service is the intended business, contracts stay open-core MIT.

## Phase 3 — settlement-layer proof for general EVM intents

Design: `docs/superpowers/specs/2026-12-15-horkos-phase3-design.md` · Plan: `docs/superpowers/plans/2026-12-15-horkos-phase3.md`

- **Automatic receipt pipeline** (`sdk/src/pipeline.ts`) — indexer watches `IntentExecuted`
  events → journal (pending/anchoring/anchored/orphaned, crash-safe reconciliation) →
  Merkle scheduler anchors batches on `ComplianceAnchor` → exporter writes
  `receipts-export.json` with per-receipt inclusion proofs. Daemon: `cd sdk && npm run pipeline`.
- **`SwapGuardModule`** (`contracts/src/modules/SwapGuardModule.sol`) — per-router
  exact-in swap caps (amount-in per tx/day, output allowlist, recipient locked to the
  policy owner); proven against an allowance-enforcing mock router incl. the approve recipe.
- **Dashboard** (`dashboard/`) — public agent-account page: policy, receipts with
  client-side inclusion verification, batches, compliance score. `cd dashboard && npm install && npm run build`.
- **ERC-8004 interop** (`sdk/src/erc8004.ts`) — anchored batches submittable as agent
  validation evidence.
- Tests: `forge test` (38), `sdk` typecheck + `test:receipts` + `test:pipeline`, dashboard `test-verify`.
- **Phase 3 local E2E** (acceptance): deploy registry/anchor/tokens/router/guard/mock-validation
  on Anvil (see `sdk/examples/phase3-e2e.ts` header), then `npx tsx examples/phase3-e2e.ts`
  → swap executes → receipt anchored → inclusion verified → ERC-8004 submitted.

## Phase 4 — ZK Proof of Compliance (hosted-prover attestation)

Design: `docs/superpowers/specs/2026-12-15-horkos-phase4-design.md` (incl. builder-check rulings D5–D10) · Plan: `docs/superpowers/plans/2026-12-15-horkos-phase4.md`

- **Circuit (private repo only, never pushed here):** Circom/Groth16, variant B Poseidon
  intent commitment adopted after spike (keccak-in-circuit measured 629k constraints —
  rejected; Poseidon variant: 6,964 constraints, ~207ms proving, **270,771 gas** verify).
  Generated verifier + fixture live in `contracts/src/zk/GeneratedGroth16Verifier.sol` /
  `contracts/test/fixtures/` with DEV-ceremony provenance (production MPC is a mainnet gate).
- **`PolicyCommitmentRegistry`** — versioned per-`(policyId, asset)` Poseidon commitments
  with onchain core-policy snapshots at registration; supersede-only recovery.
- **`ZKComplianceVerifier`** — permissionless proof submission: commitment match,
  spend-state chaining per asset (prover cannot understate cumulative spend), nullifier
  replay registry, core `usedNonce` binding (post-execution attestation, D6).
  Proof encoding: flattened `uint256[8]` in Solidity G2 order `[a0,a1,b01,b00,b11,b10,c0,c1]`.
- **TS client** (`sdk/src/zk.ts`) — Poseidon commitments (asset-keyed), `computeIntentCommitment`
  (variant B; binding recomputed from the executed tx), `HttpProverClient` (interface/client,
  no hosted service yet) + `LocalProverClient` (stdin/stdout local binary — the privacy path, D9).
- **Dashboard** — ZK Proofs panel: paste proof JSON → onchain `verifyProof` eth_call verdict.
- Deploy: `contracts/script/DeployPhase3.s.sol`, `DeployPhase4.s.sol` (needs `REGISTRY_ADDRESS`).
- Tests: `forge test` (58), `sdk` typecheck + `test:zk`, dashboard `test-verify`.
- **Phase 4 local E2E**: `npx tsx examples/phase4-e2e.ts` (see file header) → transfer executes →
  local prover proves → state chains twice → replay rejected → `PHASE4 E2E OK`.

## Phase 5 — fleet accountability, strategy guardrails, privacy extension

Spec: `docs/superpowers/specs/2026-12-15-horkos-phase5-design.md` · Plan: `docs/superpowers/plans/2026-12-15-horkos-phase5.md`

- **Fleet accountability** — dashboard fleet home (all policies for an owner/agent with
  allowance gauges + near-cap flags, click-to-load) and a **governance report generator**
  (`sdk/src/report.ts` + dashboard mirror): one-click markdown assembled from the policy
  snapshot and anchored receipts, ready to attach to a DAO proposal.
- **Strategy guardrail modules** — `TimeWindowModule` (absolute spend windows),
  `SlippageFloorModule` (amountOutMin floors on the guarded router, fail-closed),
  `OraclePauseModule` (Chainlink staleness/deviation pause, fail-closed). All veto-only,
  one-shot owner config, following the ERC-20/SwapGuard patterns. Deploy:
  `contracts/script/DeployPhase5Modules.s.sol` (needs `REGISTRY_ADDRESS`).
- **Privacy extension** — swap-scope circuit C (ETH-in + exact-in swap amount derivation;
  7,031 constraints, ~1.0s prove, ~271k gas verify — dev ceremony, D10), regenerated
  Groth16 verifier + swap fixture, and a hosted prover service in the **private** repo
  (`POST /prove` + `/health`, API-key auth, localhost-only by default). Circuit/prover
  sources remain private; only verifier + fixtures are public.
- Tests: `forge test` (79), sdk suites incl. `test:report`, dashboard build + `test-verify`.
- **Phase 5 local E2E**: `npx tsx examples/phase5-e2e.ts` (see file header) → ETH-in swap
  executes → local prover proves → spend state chains twice → replay rejected → `PHASE5 E2E OK`.

## Phase 6 — pre-deploy feature sprint

Spec: `docs/superpowers/specs/2026-12-15-horkos-phase6-design.md` · Plan: `docs/superpowers/plans/2026-12-15-horkos-phase6.md`

- **Policy-creation wizard** (dashboard Overview) — connect an injected wallet, set agent
  session key, ETH caps, targets and expiry with field-level validation *before* any wallet
  prompt, create the policy onchain, optional deposit, lands on `#/agent/<id>`.
- **Network home** — protocol totals (policies / batches / receipts anchored) and the
  latest-10 policies from chain reads, each degrading independently when unreadable.
- **Near-cap alerts** — pipeline POSTs a `near_cap` JSON webhook when an agent crosses
  85% (configurable) of its daily cap after anchoring, with per-policy cooldown;
  failures never break anchoring (`HORKOS_ALERT_WEBHOOK_URL` etc. in `examples/pipeline.ts`).
- **SDK quickstart** — `cd sdk && npm run quickstart` (Anvil + `forge build` artifacts):
  deploys registry+anchor, creates a policy, executes one agent intent, prints the
  dashboard deep link. No key literals (mnemonic-derived Anvil accounts).
- Deploy-prep: `LICENSE` (MIT open-core, prover carve-out), `SECURITY.md`,
  `CONTRIBUTING.md`, CI on every push/PR (`.github/workflows/ci.yml`).

## Layout

| Path | What |
|---|---|
| `contracts/src/PolicyRegistry.sol` | Core registry, EIP-712 validation, execution |
| `contracts/src/interfaces/IPolicyModule.sol` | Pluggable veto-only policy modules (+ Phase-2 calldata hook) |
| `contracts/src/modules/ERC20SpendModule.sol` | Phase 2: per-token spend caps from calldata |
| `contracts/src/ComplianceAnchor.sol` | Phase 2: onchain Merkle anchoring of compliance receipts |
| `contracts/test/*.t.sol` | Foundry tests (registry + ERC20 module + anchor) |
| `contracts/script/Deploy.s.sol` | Base Sepolia deployment |
| `sdk/src/agent-sdk.ts` | `createSignedIntent`, `toSmallestUnit`, EIP-712 types |
| `sdk/src/verifier.ts` | `HorkosVerifier.verify()` → `ProofOfCompliance`, `ProofProvider` seam |
| `sdk/src/receipts.ts` | Phase 2: receipts, Merkle anchoring, agent scoring |
| `sdk/src/abi.ts` | Minimal ABIs (keep in sync with Solidity) |
| `sdk/examples/demo.ts` | End-to-end sign → verify demo |
| `sdk/src/pipeline.ts` | Phase 3: indexer → journal → scheduler → exporter |
| `sdk/src/erc8004.ts` | Phase 3: ERC-8004 validation evidence submission |
| `sdk/examples/phase3-e2e.ts` | Phase 3 acceptance E2E (Anvil) |
| `dashboard/` | Phase 3: public agent-account dashboard (Vite/React) |
| `docs/STRATEGY.md` | Research, moat/IP strategy, Phase 3–4 roadmap |
| `docs/superpowers/specs/…horkos-phase3-design.md` | Phase 3 design spec (builder-check validated) |
| `docs/superpowers/plans/…horkos-phase3.md` | Phase 3 implementation plan |
| `contracts/src/zk/*` | Phase 4: commitment registry, ZK verifier wrapper, generated Groth16 verifier |
| `contracts/test/ZKCompliance.t.sol` + `ZKIntegration.t.sol` | Phase 4: wrapper tests + real-verifier fixture integration |
| `contracts/script/DeployPhase3.s.sol` / `DeployPhase4.s.sol` | Phase 3/4 stack deployment |
| `sdk/src/zk.ts` | Phase 4: Poseidon commitments, prover clients, proof submission |
| `sdk/examples/phase4-e2e.ts` | Phase 4 acceptance E2E (Anvil + local prover) |
| `docs/superpowers/specs/…horkos-phase4-design.md` | Phase 4 design spec (builder-check D5–D10) |
| `docs/superpowers/plans/…horkos-phase4.md` | Phase 4 implementation plan |
