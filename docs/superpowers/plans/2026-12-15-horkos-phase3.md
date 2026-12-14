# Horkos Phase 3 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship the Phase 3 settlement-layer proof stack: automatic receipt pipeline, SwapGuardModule, public dashboard, ERC-8004 interop — verified end-to-end on Anvil.

**Architecture:** Enforcement stays in the immutable core registry; Phase 3 adds (1) a calldata-decoding swap module following the ERC20SpendModule pattern, (2) a TS pipeline (event indexer → journal → Merkle scheduler → onchain anchor → export file), (3) a read-only dashboard that verifies inclusion proofs client-side, (4) an isolated ERC-8004 evidence module. Tasks 1–3 run as parallel workstreams against the locked interfaces below; Task 4 integrates.

**Tech Stack:** Solidity 0.8.24 + Foundry, TypeScript + viem, React + Vite (dashboard only).

**Spec:** `docs/superpowers/specs/2026-12-15-horkos-phase3-design.md` (read it first; § references below are to it)

## Global Constraints

- Core `PolicyRegistry` semantics unchanged; new behavior in modules + offchain code only.
- Open-core: contracts + SDK MIT; identity `0xBuilderAI <horkosprotocol@proton.me>`; **no co-author trailers on any commit**.
- Receipt hashing versioned (v2 below); v1 hashes must remain reproducible.
- Base Sepolia first; Anvil-only verification in this phase; no mainnet funds.
- Existing suites green: `forge test` (17), `npm run typecheck`, `npm run test:receipts` in `sdk/`.
- Fail-closed everywhere: malformed calldata, unknown selectors on a guarded router, and missing proofs all deny.

## Review Focus

- Swap `to` != policy owner must veto (compromised agent sweeping proceeds to itself) — Task 1 test.
- Malformed/short swap calldata on the configured router must veto, never pass/panic-open — Task 1 + Task 2 decoder tests.
- Duplicate txHash journaling and reorg-orphaned entries must never double-count or enter a batch — Task 2 tests.
- Crash after `submitBatch` mines but before journal marking: reconciliation by root marks anchored without double-counting receipts — Task 2 test with fake anchor.
- Dashboard inclusion verification must fail on a tampered receipt even when all other data is served by an untrusted file — Task 3 logic test.

---

### Task 1: SwapGuardModule (contracts workstream)

**Files:**
- Create: `contracts/src/modules/SwapGuardModule.sol`
- Test: `contracts/test/SwapGuardModule.t.sol` (includes an allowance-enforcing `MockRouter` + `MockERC20` with approve/allowance/transferFrom)

**Interfaces:**
- Consumes: `IPolicyModule`, `IPolicyModuleWithCalldata` (existing), registry `getPolicy` owner via hook `owner` argument (no registry call needed in pre-hook).
- Produces:
  - `constructor(address registry_)` — immutable `registry`
  - `configurePolicy(uint256 policyId, address router, address tokenIn, uint256 maxInPerTx, uint256 maxInPerDay, bool outputAllowlistEnabled)` — owner-only (check via `IRegistryPolicyView.getPolicy`, same pattern as ERC20SpendModule), one-shot (`AlreadyConfigured`), limits > 0 and perDay ≥ perTx, router/tokenIn non-zero.
  - `setAllowedOutput(uint256 policyId, address tokenOut, bool allowed)` — owner-only, requires configured.
  - `getSwapPolicy(uint256 policyId) → SwapPolicy memory`, `spentInCurrentWindow(uint256 policyId) → uint256`
  - Hooks per spec §5.2: selectors `0x38ed1739`, `0x5c11d795`, `0x7ff36ab5`, `0x18cbafe5`; word offsets: token-in selectors amountIn@4, amountOutMin@36, pathOffset@68, to@100; ETH-in amountOutMin@4, pathOffset@36, to@68. Path: length word at pathOffset, elements after. `to` must equal hook `owner`; `amountOutMin > 0`; `value == 0` on token-in selectors; ETH-in requires configured `tokenIn` == the decoded first path element and amountIn == intent value > 0; tokenOut = last path element (ETH-out selector: last must be configured WETH-as-tokenOut — encode by requiring last == `tokenIn`?? No: add config field `tokenOutForEthOut`? **Decision:** for `0x18cbafe5`, tokenOut is defined as WETH and the check is last-path-element == `weth` where `weth` is an additional immutable config field `configurePolicy(..., address weth)` appended last. Plan signature therefore: `(policyId, router, tokenIn, maxInPerTx, maxInPerDay, outputAllowlistEnabled, weth)`.

- [ ] **Step 1: Write failing tests** — valid swap records spend; per-tx veto; daily veto; `to != owner` veto; wrong first-path-token veto; output-allowlist veto; unsupported selector on router veto; malformed short calldata veto; ETH-in valid + ETH-in with `value == 0` veto; configure owner-only/one-shot. Setup must include the real recipe (spec D2): policy targets include token + router; owner enables token selector restriction for `approve`; agent-signs approve intent for router; mock router pulls `transferFrom` and reverts without allowance.
- [ ] **Step 2: Run** `forge test --match-contract SwapGuardModuleTest` — expect FAIL (contract missing).
- [ ] **Step 3: Implement** `SwapGuardModule` following `ERC20SpendModule` structure (window logic, V2 post-hook recording amountIn, events `SwapPolicyConfigured`, `SwapSpendRecorded`, errors `ZeroAddress/InvalidLimits/NotPolicyOwner/AlreadyConfigured/NotConfigured`). Path decoding via `calldataload` with explicit length bounds before every read.
- [ ] **Step 4: Run** `forge test` (whole contracts suite) — expect all green (17 existing + new).
- [ ] **Step 5: Commit** — `git add contracts/src/modules/SwapGuardModule.sol contracts/test/SwapGuardModule.t.sol && git commit -m "feat: SwapGuardModule with allowance-enforcing mock router tests"` (no trailers).

### Task 2: Receipts v2 + pipeline + ERC-8004 (TS workstream)

**Files:**
- Modify: `sdk/src/receipts.ts`, `sdk/src/abi.ts` (add `IntentExecuted` event to `policyRegistryAbi`)
- Create: `sdk/src/pipeline.ts`, `sdk/src/erc8004.ts`, `sdk/src/index.ts` (extend exports)
- Test: extend `sdk/test/receipts.ts`; create `sdk/test/pipeline.ts`
- Create: `sdk/examples/pipeline.ts` (daemon entrypoint, env config)

**Interfaces:**
- Consumes: existing `ComplianceReceipt`, `hashComplianceReceipt` (v1), `ComplianceMerkleTree`, `anchorBatch`, `complianceAnchorAbi`.
- Produces (locked names — Task 3/4 depend on these):
  - `ComplianceReceipt` extended with required `tokenIn: Address`, `tokenAmount: string`, `tokenOut: Address`; `type ComplianceReceiptV1 = Omit<ComplianceReceipt, "tokenIn"|"tokenAmount"|"tokenOut">`
  - `hashComplianceReceipt(r: ComplianceReceiptV1)` (v1, unchanged), `hashComplianceReceiptV2(r: ComplianceReceipt)` (v2: v1 fields with token fields inserted before `valid`)
  - `ComplianceMerkleTree(receipts, hashFn = hashComplianceReceiptV2)` — constructor second arg optional.
  - `SWAP_SELECTORS` const; `decodeSwapCalldata(calldata: Hex, value: bigint): {tokenIn: Address; tokenAmount: string; tokenOut: Address; matched: boolean}` — zeros (`0x000…0`, `"0"`) + `matched:false` for non-swap/malformed. Offsets mirror Task 1 exactly.
  - `JournalEntry {receipt, status: "pending"|"anchoring"|"anchored"|"orphaned", batchRoot?, batchIndex?, leafIndex?, proof?, anchorTxHash?}`
  - `ReceiptJournal` interface `append(e): Promise<boolean>`, `list(status?): Promise<JournalEntry[]>`, `update(txHash, patch): Promise<void>`, `load(): Promise<void>`; `FileReceiptJournal(filePath)` (JSONL).
  - `AnchorScheduler({journal, publicClient?, anchorAddress?, walletClient?, batchSize?, maxAgeSeconds?, bundlesDir?, exportPath?})` with `tick()`, `reconcile()`, `markAnchoredManual(root, batchIndex)`; anchoring flow per spec D3 (persist `anchoring`+root+leafIndex+proofs before broadcast; parse `BatchAnchored` from tx receipt; write-once manual bundles; exporter rewrites export file atomically after anchored transitions).
  - `ReceiptExport {version: 2, receipts: {receipt, status, batchRoot: Hex|null, batchIndex: number|null, leafIndex: number|null, proof: Hex[]}[]}` written by scheduler/exporter helper `writeReceiptExport(entries, path)`.
  - `IntentIndexer({publicClient, registryAddress, journal, confirmations?})` with `start(): () => void`, `backfill(fromBlock: bigint): Promise<number>`; journals receipts reconstructed from `IntentExecuted` logs + tx calldata via `decodeSwapCalldata`; `reconcileOrphans()` (receipt-null → `orphaned`) called from `startPipeline` tick.
  - `startPipeline(config): {stop(): void}` wiring indexer + scheduler interval.
  - `erc8004.ts`: `validationRegistryAbi`, `buildValidationEvidence({tree, agentId, validatorAddress, requestURI?}) → {agentId: bigint, validatorAddress, requestURI: string, requestHash: Hex}` (requestHash = tree.root; default URI `horkos://batch/<root>`), `submitValidationRequest({walletClient, validationRegistry, evidence}): Promise<Hex>`, `getValidationStatus({publicClient, validationRegistry, agentId, validatorAddress}): Promise<{registered: boolean; score: number | null}>` (tolerate spec drift in return shape — decode defensively).

- [ ] **Step 1: Write failing tests** — v2 hash determinism + tamper sensitivity; v1 hash unchanged for a v1 fixture; decoder vectors for all 4 selectors (built with viem `encodeFunctionData` against a V2-router ABI in-test) + malformed short calldata → unmatched zeros; journal dedup; scheduler with fake journal+fake submitter: batch threshold triggers, proofs stored, export file written, manual mode writes bundle once and `markAnchoredManual` completes without wallet, reconcile-after-crash marks anchored by root without re-appending; ERC-8004 evidence builder fields.
- [ ] **Step 2: Run** `npm run typecheck && npm run test:receipts` — expect FAIL.
- [ ] **Step 3: Implement** per Interfaces above. Keep `computeAgentScore` signature working for v2 receipts (extra fields ignored by scoring).
- [ ] **Step 4: Run** `npm run typecheck && npm run test:receipts && npx tsx test/pipeline.ts` — expect PASS. Update `package.json` script `test:pipeline`.
- [ ] **Step 5: Commit** — `git add sdk/src sdk/test sdk/examples/pipeline.ts sdk/package.json && git commit -m "feat: receipts v2, pipeline journal/scheduler/indexer, ERC-8004 evidence module"` (no trailers).

### Task 3: Dashboard (frontend workstream)

**Files:**
- Create: `dashboard/package.json`, `dashboard/vite.config.ts`, `dashboard/tsconfig.json`, `dashboard/index.html`, `dashboard/src/main.tsx`, `dashboard/src/App.tsx`, `dashboard/src/lib/verify.ts`, `dashboard/src/lib/types.ts`

**Interfaces:**
- Consumes (locked from Task 2, do **not** import sdk internals — mirror types locally): `ReceiptExport {version:2, receipts:{receipt:{policyId,owner,agent,targetContract,functionSelector,valueWei,nonce,intentHash,registry,chainId,executedTxHash,blockNumber,timestamp,valid,tokenIn,tokenAmount,tokenOut}, status,batchRoot,batchIndex,leafIndex,proof[]}[]}`; anchor reads via viem `batchCount/getBatch/totalReceiptsAnchored`; policy reads via registry ABI shapes (`getPolicy`, `spentInCurrentWindow`, `remainingDailyAllowance`, `policyBalance`).
- Produces: `verifyInclusionLocal(leaf, proof, root): boolean` + `hashPairLocal` in `lib/verify.ts` (sorted-pair keccak, must match `ComplianceAnchor.verifyInclusion`), and `hashReceiptV2Local(receipt)` mirroring Task 2's v2 encoding (encodePacked field order identical) — used to recompute leaves from export receipts, never trusting provided hashes.
- UI: query-param inputs (`?registry=&anchor=&policyId=&rpc=&receipts=`), sections Policy / Receipts (load from URL or file-drop; per-receipt Verify button showing ✓/✗ from local recomputation) / Batches / Score (recompute score breakdown locally with the documented formula; do not import SDK).

- [ ] **Step 1: Write failing check** — `lib/verify` unit vectors: build 3 leaves via local hashPair, root, proof for leaf 0 verifies; tampered receipt value → recomputed leaf fails.
- [ ] **Step 2: Scaffold** Vite+React+TS app; `npm install` in `dashboard/`; run the check (expect FAIL before lib done).
- [ ] **Step 3: Implement** lib + App sections per Interfaces. Styling: clean, minimal, dark-on-light data layout — no wallet connection, no backend calls except read RPC + receipts URL fetch.
- [ ] **Step 4: Run** `npm run build` in `dashboard/` and the verify check — expect PASS.
- [ ] **Step 5: Commit** — `git add dashboard && git commit -m "feat: public agent-account dashboard with client-side inclusion verification"` (no trailers). Add `dashboard/node_modules` (already covered by root `.gitignore` `node_modules/`).

### Task 4: Integration & acceptance (integrator, after Tasks 1–3)

**Files:**
- Create: `sdk/examples/phase3-e2e.ts`
- Modify: `README.md` (Phase 3 section + layout), `docs/STRATEGY.md` (status note only if needed)

**Interfaces:**
- Consumes: Task 1 `SwapGuardModule` + mock router (deploy mock router via `forge create` script or Anvil deploy of test contract bytecode — integrator chooses the simplest reproducible path and documents it in the example header), Task 2 pipeline + ERC-8004 mock (deploy a minimal mock validation registry locally if no live ERC-8004 on Anvil).

- [ ] **Step 1:** Run full suites: `forge test`, `npm run typecheck`, `npm run test:receipts`, `npm run test:pipeline`, dashboard `npm run build` — all green.
- [ ] **Step 2:** Anvil E2E: deploy registry+anchor+swapguard+mock token/router+mock ERC-8004; create policy (targets token+router), fund, approve via restricted intent, configure swap guard (recipient=owner rule), agent swaps → pipeline journals → scheduler anchors batch → export written → inclusion verifies → ERC-8004 evidence submitted against mock.
- [ ] **Step 3:** README Phase 3 section; final `git status` clean except intended files.
- [ ] **Step 4: Commit** — `git add -A && git commit -m "feat: Phase 3 integration — pipeline E2E and docs"` (no trailers), push `origin main`.

## Self-review (done at plan write)

- **Spec coverage:** §5.1→Task 2 (journal/indexer/scheduler/exporter) + Task 4 E2E; §5.2→Task 1; §5.3→Task 2; §5.4→Task 3; §5.5→Task 2; §6→Tasks 1–4 steps; D1–D4 folded into Tasks 1–3 interfaces. No gaps.
- **Interfaces locked across parallel tasks:** receipt v2 fields, `decodeSwapCalldata` signature, `ReceiptExport`/`JournalEntry` shapes, dashboard-local verification duplication — parallel-safe (no shared file edits between Tasks 1/2/3 except `sdk/src/index.ts` owned by Task 2).
- **Review Focus** items each map to a named test in Tasks 1–3.
