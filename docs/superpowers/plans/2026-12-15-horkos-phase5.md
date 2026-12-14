# Horkos Phase 5 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fleet accountability productization, three strategy-guardrail modules, and the privacy-tier extension (swap circuit + hosted prover) — integrated and verified.

**Architecture:** Spec `docs/superpowers/specs/2026-12-15-horkos-phase5-design.md`. Three disjoint workstreams (dashboard+report TS / Solidity modules / private prover+circuit), integrated by controller. Core registry untouched; modules veto-only; circuit/prover sources stay in private repo `/Users/bharath/horkos-prover`.

**Tech Stack:** Solidity 0.8.24/Foundry, TypeScript+viem, React+Vite dashboard, Circom/Groth16 (private).

## Global Constraints

- No admin/upgrade/loosening anywhere; modules veto-only with one-shot owner-only config.
- Public repo gets NO circuit/prover sources — generated verifier + fixtures only (leak-checked at integration).
- All commits `0xBuilderAI <horkosprotocol@proton.me>`, no co-author/Claude trailers.
- Existing suites stay green: forge (58), sdk typecheck + receipts/pipeline/zk tests, dashboard build + test-verify.
- Fail-closed: malformed calldata, stale/bad oracle data, missing proofs all deny.

## Review Focus

- Fleet health flags must derive from onchain reads, never receipts-file claims — a tampered export must not fake fleet health.
- OraclePauseModule must fail closed on stale/incomplete rounds and reverting feeds (mock-feed tests for each).
- Swap-circuit v2 must not weaken v1: existing fixture/integration test updated to the new verifier OR fallback documented with v1 verifier retained.
- Hosted prover endpoint must never fabricate proofs on error and must require the API key when configured.

---

### Task 1: Fleet accountability (dashboard + report)

**Files:**
- Create: `sdk/src/report.ts`, `sdk/test/report.ts`
- Modify: `dashboard/src/App.tsx`, `dashboard/src/lib/policy.ts`, `dashboard/src/styles.css`

**Interfaces:**
- Produces `generateGovernanceReport(input: {policyId: string; policy: PolicyView-ish; owner: Address; agent: Address; registry: Address; anchor?: Address; receipts: ReceiptExportEntry[]; generatedAt: number}): string` — markdown with: title/header, policy snapshot table (owner/agent/caps/expiry/status from passed policy values), summary (counts by status, total value, distinct targets — recompute locally, do not trust score fields), receipts table (date, human action via caller-supplied label fn optional — keep report core text-only from receipt fields: tx hash, nonce, token leg or value, batch), verification section (anchored count, batch roots list). Pure function, no IO.
- Dashboard: fleet section in Overview — after portfolio lookup, render one row per found policy ID with best-effort reads (`getPolicy`, `spentInCurrentWindow`, `remainingDailyAllowance`, `policyBalance`): status pill, mini gauge (spent/cap), near-cap flag ≥85% (`badge warn "near cap"`), click row → `loadPolicy(id)`. Cap reads at first 20 IDs with a note.
- Dashboard: "Download governance report" button in Overview (enabled when policy + receipts export loaded) → builds markdown via a local mirror of the report builder (duplicate the pure logic in dashboard lib or construct from SDK-shaped inputs locally — must not import sdk/) and downloads `horkos-report-policy-<id>.md`.

- [ ] **Step 1:** Failing tests: `sdk/test/report.ts` (sections, counts, escaping of `|` in fields, empty receipts) + dashboard test-verify additions for fleet merge logic if extracted to lib (pure helpers in `lib/policy.ts`: merge/dedupe/sort policy IDs, near-cap predicate).
- [ ] **Step 2:** Implement `sdk/src/report.ts` + test; implement dashboard fleet section + report download; run sdk typecheck/tests + dashboard build/test-verify.
- [ ] **Step 3:** Commit `feat: fleet accountability — governance report generator + fleet home`.

### Task 2: Strategy guardrail modules (contracts)

**Files:**
- Create: `contracts/src/modules/TimeWindowModule.sol`, `contracts/src/modules/SlippageFloorModule.sol`, `contracts/src/modules/OraclePauseModule.sol`
- Test: `contracts/test/StrategyModules.t.sol` (MockFeed included there)

**Interfaces (all pattern-clone ERC20SpendModule: constructor(registry), one-shot owner-only configure via registry getPolicy, immutable config, veto-only pre-hook, empty v1 post-hook):**
- `TimeWindowModule.configurePolicy(policyId, guardedTarget, windowStart, windowEnd)` — guardedTarget 0 = all targets; `windowEnd > windowStart`; pre-hook: if configured && (guardedTarget==0 || target==guardedTarget) require `windowStart <= block.timestamp <= windowEnd`. Views: `getTimeWindowPolicy`.
- `SlippageFloorModule.configurePolicy(policyId, router, floorAmountOutMin)` — pre-hook: if target != router pass; if target == router require selector ∈ {0x38ed1739, 0x5c11d795, 0x7ff36ab5, 0x18cbafe5} and decoded amountOutMin ≥ floor (offsets: token-in selectors word2 @36; ETH-in word1 @4; ETH-out word2 @36); malformed calldata → false. Views: `getSlippageFloorPolicy`.
- `OraclePauseModule.configurePolicy(policyId, guardedTarget, feed, maxStalenessSeconds, referencePrice, maxDeviationBps)` — `referencePrice=0` disables deviation check; pre-hook fail-closed: feed call reverts / `updatedAt==0` / `answeredInRound < roundId` / `block.timestamp-updatedAt > maxStaleness` / `answer <= 0` / deviation > maxDeviationBps (when enabled) → false. Uses Chainlink `latestRoundData()` interface defined locally. Views: `getOraclePausePolicy`.

- [ ] **Step 1:** Failing tests per module incl. boundary values (window edges inclusive, floor equality passes, stale by 1s fails, deviation exactly at bps passes/>bps fails, incomplete round fails, feed revert fails closed, unconfigured pass-through, configure owner-only/one-shot).
- [ ] **Step 2:** Implement all three; run full `forge test`.
- [ ] **Step 3:** Commit `feat: strategy guardrail modules (time window, slippage floor, oracle pause)`.

### Task 3: Privacy extension (private repo + public artifacts)

**Files (private `/Users/bharath/horkos-prover`):**
- Create: `circuits/compliance_c.circom` (swap-scope extension of compliance_b), `scripts/prove-core.mjs` (shared prove logic extracted from prove-stdin), `scripts/serve.mjs` (HTTP POST /prove + GET /health, `x-api-key` vs env `PROVER_API_KEY` when set, binds 127.0.0.1:$PORT default 8787)
- Modify: `scripts/prove-stdin.mjs` (delegate to prove-core)
- Copy into public worktree: `contracts/src/zk/GeneratedGroth16Verifier.sol` (REPLACED only if circuit C passes gates), `contracts/test/fixtures/zk-test-vector-swap.json`

**Interfaces:**
- Circuit C: same 9 public signals/order/formulas as B; adds swap selector handling *inside* amount derivation: selectors 0x38ed1739/0x5c11d795 (amount=word1), 0x7ff36ab5 (amount=value), 0x18cbafe5 (amount=word1); `target` input = router (asset allowlist subject); recipient unchecked in-circuit (documented: onchain SwapGuard enforces to==owner at execution). Gates: constraints ≤ 25,000 non-linear, prove ≤ 2s (snarkjs), verify gas ≤ 500k Anvil. If gates fail: keep B verifier/fixtures untouched and report numbers (fallback ruling).
- prove-core export: `generateProof(request, {wasmPath, zkeyPath}) → {proof:{a,b,c}, publicSignals}` in the TS client's locked shape (decimal strings, pi_ stripped to 2/2x2/2). serve.mjs maps HTTP JSON → same core; errors → 400/503 JSON, never fake proofs; missing API key when configured → 401.

- [ ] **Step 1:** Implement circuit C + witness generation for a canonical swap vector (mirror B's canonical params, swap calldata via a router ABI encoding in-script).
- [ ] **Step 2:** Compile, prove (snarkjs; rapidsnark if quick), verify locally + Anvil gas via generated verifier deploy (temp harness ok, not committed).
- [ ] **Step 3:** Refactor prove-core + serve.mjs; curl-smoke /health and /prove on localhost with the canonical request; wrong-key → 401 when key env set.
- [ ] **Step 4:** If gates pass: copy regenerated verifier + swap fixture into public worktree and commit `feat: generated Groth16 verifier (swap-scope circuit) + swap fixture`; private repo commit locally (never push). If gates fail: no public commit; report numbers.

### Task 4: Integration (controller)

- [ ] Cherry-pick/merge Tasks 1–3; if circuit C landed, update `ZKIntegration.t.sol` fixture to swap vector OR keep B fixture test if verifier replaced (integrator decides by running it — both fixtures must pass against the shipped verifier; if C replaces B, B fixture test is updated to C swap fixture and B test vector retained as file only).
- [ ] `DeployPhase5Modules.s.sol` (TimeWindow, SlippageFloor, OraclePause deployments wired to registry from env) + Anvil smoke.
- [ ] Full suites: forge, sdk (typecheck+receipts+pipeline+zk+report), dashboard build+test-verify. README Phase 5 section. Leak check (no circuit sources). Commit, push branch, fast-forward main, push main.

## Self-review (done at plan write)

- Spec coverage: fleet→T1, strategy→T2, privacy→T3, integration→T4. ZK swap scope + hosted prover explicitly bounded (D-items in spec §10-style rulings to be recorded by controller if spike fallback triggers).
- Parallel safety: T1 (dashboard/sdk-report), T2 (contracts modules), T3 (private + zk artifacts) touch disjoint files; only T3 replaces `GeneratedGroth16Verifier.sol`, which T2 does not touch. Ruling: swarm parallelism per user instruction (Phase 3/4 precedent), controller reviews each diff at integration.
