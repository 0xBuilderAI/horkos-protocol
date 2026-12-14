# Horkos Phase 3 Design — Settlement-Layer Proof for General EVM Intents

**Status:** approved approach (2026-12-15), pending spec approval
**Author:** 0xBuilderAI
**Supersedes / extends:** Phase 1 (`db0b417`), Phase 2 (`49bdca5`), `docs/STRATEGY.md`

## 1. Intent and why

Horkos lets an AI agent execute onchain actions under an owner's immutable policy,
without the agent ever holding funds or the master key. Phase 1 built enforcement;
Phase 2 built the evidence primitives (ERC-20 module, Merkle anchoring, receipts).

Research (Dec 2026) showed enforcement is commoditizing — ERC-7710 caveat enforcers,
Turnkey/Coinbase/Crossmint policy engines — while all independent competitors
(Axiru, Rein, Boundra, Aperture) are **payments/x402-centric** and enforce at a hook,
hosted engine, or trusted enclave rather than at settlement.

Phase 3 therefore builds the defensible wedge: **general EVM intents** (swaps, DeFi,
treasury ops — not just payments), enforced by a permissionless contract at execution,
with a **public, anchored audit trail** anyone can verify. Horkos is AI-native
infrastructure: a probabilistic agent proposes intents; deterministic policy+proof
decides what is allowed. ZK privacy proofs are Phase 4, after the public trail exists.

## 2. Goals, non-goals, anti-goals

**Goals**
1. Automatic receipt pipeline: execution → journaled receipt → anchored Merkle batch,
   with no manual step (the missing middle from Phase 2 review).
2. A general-intent module beyond plain token transfers: `SwapGuardModule`.
3. A public, read-only agent-account dashboard: policy, receipts, scores, inclusion
   proofs verifiable client-side.
4. ERC-8004 interop: anchored batches submittable as validation evidence/reputation
   signals against an agent identity.
5. Everything verifiable locally end-to-end (Anvil) before any Base Sepolia deployment.

**Non-goals**
- ZK privacy proofs (Phase 4); x402 payment flows (competitors' lane); multi-chain
  (Base first); token launch; hosted multi-tenancy (single-node journal file MVP);
  Uniswap V3 `exactInputSingle` decoding (Phase 3.1 candidate); wallet connection in
  the dashboard (address/policy inputs only).

**Anti-goals (failure even if it "works")**
- A receipt pipeline that silently drops or double-counts executions.
- A dashboard that asks users to trust its server instead of verifying proofs locally.
- Any new admin/upgrade path in the core registry; any AI/heuristic component inside
  enforcement (advisory only, forever).

## 3. Constraints

- Core `PolicyRegistry` semantics unchanged (immutable limits, no admin, CEI,
  non-reentrant). New behavior goes in modules + offchain code only.
- Open-core boundary stands: contracts + SDK MIT; future prover proprietary.
- Existing Phase 1/2 tests must stay green; receipt hashing is versioned (v2 below),
  never silently mutated.
- Base Sepolia first; Anvil for all verification. No mainnet funds.
- Identity: all commits `0xBuilderAI <horkosprotocol@proton.me>`, no co-author trailers.

## 4. Approaches considered

- **A) Settlement-layer proof for general EVM intents (CHOSEN).** Wire the pipeline,
  dashboard, ERC-8004 submission, swap-guard module. Trades: broadest surface, but
  each piece is independently shippable/testable; creates the receipt corpus (moat).
- **B) Head-on x402 payments control plane** (Axiru/Rein lane). Rejected: fourth entrant,
  requires operating a hosted engine, abandons our settlement-layer advantage.
- **C) ZK-privacy-first** (Aperture/ERC-8354/Nulth lane). Rejected for now: crowded
  prior art, slowest to revenue, and privacy removes the public audit trail that DAOs
  (beachhead customer) actually want. Revisit as Phase 4 optional mode.

## 5. Components

### 5.1 Receipt pipeline (`sdk/src/pipeline.ts`, new)

- **`ReceiptJournal`** interface: `append(entry): Promise<boolean>` (false = duplicate
  txHash, idempotent), `listPending(): Promise<JournalEntry[]>`,
  `markAnchored(txHashes, batch)`. MVP implementation: append-only JSONL file store
  (loads txHash index at startup). Entries wrap the receipt with journal status
  `pending | anchoring | anchored | orphaned` (+ batch root/index/tx when anchored).
  **Crash/reorg semantics (builder-check decision D3):** when submitting, the scheduler
  persists `{root, txHash}` in `anchoring` state *before* awaiting confirmation; on
  startup it reconciles `anchoring` entries against onchain `BatchAnchored` events by
  root and marks them `anchored` without re-submitting. Anchoring is therefore
  at-least-once (a duplicate root batch is harmless evidence) while journaling is
  exactly-once per txHash. Entries only enter `pending` after the confirmation
  threshold; if a journaled tx later proves reorged-out (receipt null), reconciliation
  marks it `orphaned` and excludes it from all future batches/scores. In manual
  (no-wallet) mode the scheduler writes each bundle **once** to `bundles/<root>.json`
  (write-if-absent; repeated ticks never re-emit) and an operator marks entries
  anchored via `markAnchoredManual(root, batchIndex)` after submitting themselves.
- **`IntentIndexer`**: subscribes via viem `watchEventLogs` to `IntentExecuted` on the
  registry; reconstructs a receipt from event fields + `getTransaction` (for calldata
  decoding, §5.2 TS decoder) + block timestamp. Only journals after the execution tx
  has ≥ `confirmations` block confirmations (configurable, default 1 on Anvil/local,
  documented reorg caveat for Base). Rebuild-from-scratch mode: `backfill(fromBlock)`
  using `getLogs` for restarts.
- **`AnchorScheduler`**: when pending count ≥ `batchSize` (default 100) or oldest pending
  age ≥ `maxAgeSeconds` (default 3600), builds `ComplianceMerkleTree`, then either
  submits via injected wallet client (`anchorBatch`) and parses the `BatchAnchored`
  event from the receipt to fill journal metadata, or — with no wallet configured —
  emits a manual-anchor bundle `{root, count, proofs}` and stays pending.
  After every anchoring (auto or manual-marked), the scheduler stores each receipt's
  inclusion proof + batch metadata on its journal entry and the exporter atomically
  rewrites `receipts-export.json` (§5.4 contract) — this exporter duty is part of the
  pipeline example service, so the dashboard never needs a backend.
- **Orchestrator**: `startPipeline(config)` wires indexer → journal → scheduler →
  optional periodic tick; returns a stop handle. Library-first; `examples/pipeline.ts`
  runs it as a daemon against env config (mirror existing example env style).
- Swap decoding for receipts: `decodeSwapCalldata(calldata, value)` in `receipts.ts`,
  shared shape with §5.2, returns `{tokenIn, tokenAmount, tokenOut}` or zeros for
  non-swap calls. Generic executions journal zero token fields.

### 5.2 SwapGuardModule (`contracts/src/modules/SwapGuardModule.sol`, new)

Pattern-clone of `ERC20SpendModule` (one-shot owner-only config, smallest-unit caps,
rolling 24h window anchored at first spend, V2 calldata post-hook records spend).

- **Config (per policy, immutable):** `router` (the one DEX router this module guards),
  `tokenIn` (expected input token; for ETH-in swaps the WETH address), `weth`
  (canonical wrapped-native address, used to validate ETH-out swaps),
  `maxInPerTx`, `maxInPerDay` (smallest units of `tokenIn`),
  `outputAllowlistEnabled` + per-policy `allowedOutput` mapping set by owner.
- **Scope:** if `target != router`, pass (other modules/core still apply). If
  `target == router`, fail closed: only whitelisted selectors pass.
- **Supported selectors (exact-in only):**
  - `swapExactTokensForTokens(uint256,uint256,address[],address,uint256)` `0x38ed1739`
    — amountIn = word 1; path decoded from dynamic array; tokenOut = last path element.
  - `swapExactTokensForTokensSupportingFeeOnTransferTokens(...)` `0x5c11d795`
    — same layout.
  - `swapExactETHForTokens(uint256,address[],address,uint256)` `0x7ff36ab5`
    — amountIn = intent `value`; tokenIn must equal configured WETH.
  - `swapExactTokensForETH(uint256,uint256,address[],address,uint256)` `0x18cbafe5`
    — amountIn = word 1; tokenOut := WETH (path last element must be WETH).
- **Checks (pre-hook):** amountIn ≤ per-tx cap; amountIn ≤ daily remaining; first path
  element == configured `tokenIn` (for ETH-in: `intent.value` path); if output allowlist
  enabled, tokenOut ∈ allowlist. Short/malformed calldata → veto.
  **Recipient/intermediate-word rules (builder-check decision D1):** the decoded swap
  `to` recipient **must equal the policy owner** (the `owner` hook argument) — swap
  proceeds always return to the owner and can never be directed to the agent; a
  configurable recipient allowlist is out of scope for Phase 3. `amountOutMin` must be
  > 0 on all four selectors. Native `value` must be 0 on token-in selectors, and on
  ETH-in selectors must equal the decoded amountIn (> 0). Intermediate path tokens are
  not separately checked (router-internal hops; only first/last are custody-relevant).
- **Allowance/funding flow (builder-check decision D2):** a real router pulls `tokenIn`
  via `transferFrom` from the registry, which therefore needs (a) a token balance and
  (b) a router allowance. The approved setup recipe — documented, not core-enforced —
  is: fund the registry with `tokenIn`; owner performs a one-time `approve(router, cap)`
  intent with token selector restrictions enabled (core dangerous-selector opt-in), cap
  ≤ per-tx cap; repeat per funding period. A policy using SwapGuard must **not** also
  attach `ERC20SpendModule` to the same token (it vetoes `approve`). Phase 3 acceptance
  uses a **mock router that enforces real allowance semantics** (pulls via
  `transferFrom`, reverts without allowance, sends output to `to`), proving the recipe
  end-to-end on Anvil; a live Uniswap fixture is Phase 3.1 scope.
- **Post-hook (V2):** records amountIn into the rolling window (infallible-by-construction,
  same argument as ERC20SpendModule: pre-hook proved `amountIn ≤ remaining`).
- **Explicitly not covered:** exact-out swaps (amount is an output bound, not input spend),
  V3 structs, aggregators with nested calls — fail-closed veto on the configured router
  for any other selector is the safe default; owners route those via other policies.

### 5.3 Receipts v2 (`sdk/src/receipts.ts`, extended)

- `ComplianceReceipt` gains `tokenIn: Address`, `tokenAmount: string`, `tokenOut: Address`
  (zeros/`"0"` for non-token executions). New `hashComplianceReceiptV2` includes them in
  canonical order (appended before `valid`); **v1 hash function retained/exported** so
  Phase-2 receipts remain verifiable. `ComplianceMerkleTree` accepts a hash function
  (default v2); a tree never mixes versions (constructor throws if mixed by field shape —
  builder may instead type-tag receipts with `version: 1|2` if simpler).
- `decodeSwapCalldata` (§5.1) lives here, mirroring §5.2 selector/offset rules exactly.
- Scoring unchanged in formula (v2 receipts carry same fields scoring reads).

### 5.4 Dashboard (`dashboard/`, new)

- Vite + React + TypeScript, viem read client. No backend, no wallet connect (MVP).
- Inputs via URL query (`?registry=&anchor=&policyId=&rpc=`) with sensible Base Sepolia
  defaults from env (`VITE_*`).
- Sections: **Policy** (owner, agent, limits, expiry, revoked, modules list if readable,
  spent window + remaining, registry balance); **Receipts** (**export contract (D4):**
  the pipeline exporter (§5.1) atomically writes `receipts-export.json` —
  `{version, receipts: [{receipt, status, batchRoot, batchIndex, leafIndex, proof[]}]}` —
  with per-receipt inclusion proofs captured at anchor time; loaded from
  `VITE_RECEIPTS_URL` *or* a file the user drops in, no server trust assumed);
  per-receipt **Verify inclusion** button recomputing leaf→proof→root in-browser;
  **Batches** (root, count, timestamp, submitter from anchor contract);
  **Score** with formula breakdown (`computeAgentScore` imported from SDK).
- Verification is client-side only: the page must remain correct with the receipts
  service fully untrusted. All RPC reads are view calls.

### 5.5 ERC-8004 interop (`sdk/src/erc8004.ts`, new)

- Minimal validation-registry ABI (`validationRequest(uint256,address,string,bytes32)`,
  `getValidationStatus` read) isolated in this module because the spec is still evolving.
- `buildValidationEvidence(tree, {agentId, validatorAddress, requestURI?})` →
  `{agentId, validatorAddress, requestURI, requestHash}` where `requestHash` = batch
  Merkle root (the anchored commitment is the evidence pointer); default URI
  `horkos://batch/<root>` overridable (IPFS/HTTPS metadata URI in production).
- `submitValidationRequest(walletClient, registryAddress, evidence)` — one write,
  returns tx hash. Read helper `getValidationStatus(...)` for dashboards.
- Requires an existing ERC-8004 `agentId` (ERC-721 identity) — Horkos does not mint
  identities in Phase 3; integrator supplies it.

## 6. Verification plan

- **Forge:** SwapGuard tests with a mock router (valid swap records spend; per-tx veto;
  daily veto; wrong tokenIn veto; output-allowlist veto; unsupported selector on router
  veto; ETH-in path). Existing 17 tests untouched/green.
- **TS unit:** receipts test extended (v2 hash determinism, v1 compat, swap decoder for
  the four selectors + malformed calldata, journal dedup, scheduler batching with a fake
  anchor submitter, ERC-8004 evidence builder).
- **Dashboard:** `npm run build` + typecheck inside `dashboard/`; inclusion verification
  exercised via the receipts test vectors (same code path).
- **Anvil E2E (extended):** agent executes a mock-router swap → pipeline journals →
  batch anchors on `ComplianceAnchor` → receipt inclusion verifies against anchored
  root → ERC-8004 mock validation request submitted. This is the Phase 3 acceptance test.

## 7. Risks & mitigations

- **Router heterogeneity** (aggregators, V3): fail-closed scoping to configured routers;
  document covered selectors as the supported set; owners use separate policies otherwise.
- **Indexer/reorg correctness:** confirmation threshold + txHash idempotency + status
  machine; backfill is deterministic from logs.
- **ERC-8004 spec churn:** single isolated module; evidence = root hash, which survives
  ABI changes.
- **Dashboard scope creep:** read-only, no wallet, no backend — hard non-goals above.

## 8. Left to the builder

- Exact journal file format details and scheduler tick implementation.
- Dashboard styling/layout and component structure.
- Whether receipt versioning is a field or separate types (either is acceptable if
  v1 hashes remain reproducible).
- Mock router/registry test fixtures and test organization.
- Env var naming consistent with existing `HORKOS_*` convention.

## 9. Success criteria

1. `forge test` green incl. new SwapGuard suite; existing suites unchanged.
2. `npm run typecheck && npm run test:receipts` green in `sdk/`; dashboard builds.
3. Anvil E2E (§6) passes end-to-end with the real pipeline (not hand-built receipts).
4. README Phase 3 section + layout updated; committed/pushed as `0xBuilderAI`,
   no co-author trailers.

## 10. Design validation (builder-check resolutions, 2026-12-15)

A fresh builder read this spec cold and raised four decision points; all four are
resolved above as **D1** recipient/word rules (§5.2), **D2** allowance-flow scope
(§5.2 — allowance-enforcing mock router + documented recipe), **D3** journal
lifecycle/crash semantics (§5.1 — `anchoring` state, reconciliation, at-least-once
anchoring, `orphaned` status), **D4** dashboard export contract (§5.4 — exporter
writes proofs, dashboard verifies client-side). Cross-checked invariants: enforcement
remains at the contract layer (no new trusted component), receipts remain
tamper-evident only with inclusion proofs, scoring remains advisory-only, and every
component has a local (Anvil/unit) acceptance test in §6.
