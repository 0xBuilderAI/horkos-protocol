# Horkos Phase 6 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task.

**Goal:** Pre-deploy feature sprint: policy-creation wizard, network home, near-cap webhook alerts, SDK quickstart, deploy-prep docs.

**Architecture:** Spec `docs/superpowers/specs/2026-12-15-horkos-phase6-design.md`. Two parallel workstreams (dashboard / sdk+pipeline) with disjoint files; controller does deploy-prep docs concurrently and integrates.

**Tech Stack:** React+Vite+viem (dashboard), TypeScript+viem (sdk), Foundry artifacts for quickstart deploys.

## Global Constraints

- No new contracts, no core changes. Dashboard read-only except wizard writes via the user's own injected wallet.
- No new runtime deps (viem already present in both packages); no key literals anywhere (mnemonic-derived Anvil accounts in examples).
- All commits `0xBuilderAI <horkosprotocol@proton.me>`, no trailers. Existing suites stay green.

## Review Focus

- Wizard must never send a tx with invalid inputs (caps ordering, bad addresses, empty targets) — validation before wallet prompt.
- Network-home reads must degrade independently (unset anchor/RPC down ≠ blank page errors).
- Alert webhook failure must never break anchoring; cooldown must prevent spam loops.
- Quickstart must fail with an actionable message when artifacts/Anvil are missing, not a stack dump.

---

### Task 1: Dashboard wizard + network home (frontend workstream)

**Files:**
- Create: `dashboard/src/lib/wallet.ts`
- Modify: `dashboard/src/App.tsx`, `dashboard/src/lib/policy.ts`, `dashboard/src/styles.css`, `dashboard/test-verify.mts`

**Interfaces:**
- Produces: `getInjectedProvider(): EIP1193 | undefined`; `connectInjectedWallet(): Promise<{address: Address; chainId: number}>` (eth_requestAccounts + eth_chainId, plain errors); `chainForRpc(rpc: string)` → anvil if rpc contains 127.0.0.1/localhost else baseSepolia; pure validators exported for tests: `parseCapEther(input: string): bigint` (parseEther, throws on invalid/negative), `validatePolicyDraft({agent, perTxEther, perDayEther, targetsText, expiryDays}): {agent: Address; maxPerTx: bigint; maxPerDay: bigint; targets: Address[]; expiryDays: number}` (throws with field-named messages; perDay ≥ perTx; ≥1 valid unique target; expiryDays integer 1..3650).
- App: wizard card at top of Overview (collapsible via `<details>`-style toggle state, default closed when a policy is loaded, open when none): fields agent/caps/targets/expiry-days/optional deposit ETH; Connect wallet button (shows short address when connected), Create policy button (disabled until connected+valid), status line. On success: `loadPolicy(newId)` (hash sync already handled there).
- Network home: stat strip (Policies total / Batches / Receipts anchored — each best-effort via `policyCount`, `batchCount`, `totalReceiptsAnchored`; "—" when unreadable) + latest policies row (last 10 IDs descending from policyCount, click loads). Reads independent of loaded policy state.

- [ ] **Step 1:** Failing logic checks in test-verify (validator boundaries: equal caps pass, perDay<perTx throws, bad agent throws, duplicate targets deduped, empty targets throws, expiry 0/3651 throws; latest-IDs helper if extracted purely).
- [ ] **Step 2:** Implement wallet lib + wizard + network home; CSS for wizard/stat strip/latest row matching current dark glass system.
- [ ] **Step 3:** `npm run build && npm run test-verify` green. Commit `feat: policy creation wizard + network home stats/latest policies`.

### Task 2: Pipeline alerts + SDK quickstart (backend workstream)

**Files:**
- Modify: `sdk/src/pipeline.ts`, `sdk/examples/pipeline.ts`, `sdk/package.json` (+`quickstart` script)
- Create: `sdk/examples/quickstart.ts`
- Test: extend `sdk/test/pipeline.ts`

**Interfaces:**
- Produces: `AnchorScheduler` opts add `registryAddress?: Address`, `alertWebhookUrl?: string`, `alertThresholdPercent?: number` (default 85), `alertCooldownMs?: number` (default 3_600_000); `startPipeline` config passes `alertWebhookUrl/alertThresholdPercent/alertCooldownMs` through. After a successful anchor tick, for each unique policyId among just-anchored receipts: read `spentInCurrentWindow` + `getPolicy.maxSpendPerDay` via scheduler's publicClient; if percent ≥ threshold and cooldown elapsed, `fetch(POST json {event:"near_cap",policyId,spent,cap,percent,timestamp})`; catch/log-stderr only. All reads best-effort.
- `examples/quickstart.ts`: loads artifacts from `../../contracts/out/PolicyRegistry.sol/PolicyRegistry.json` and `ComplianceAnchor.sol/ComplianceAnchor.json` (clear error → "run forge build in contracts/ first"); Anvil at `HORKOS_RPC_URL` (default 127.0.0.1:8545); mnemonic-derived owner/agent; deploys both contracts, creates policy (agent, 1 ETH/day caps, targets [recipient]), deposits 0.5 ETH, agent signs+relayer executes a 0.1 ETH transfer intent, prints policyId/registry/dashboard hash (`#/agent/<id>`). No pipeline/prover in quickstart scope.

- [ ] **Step 1:** Failing tests: alert fires once crossing threshold (stub publicClient reads + stub fetch captured), below threshold silent, cooldown suppresses repeat, fetch failure doesn't throw, manual-mode (no webhook) unchanged.
- [ ] **Step 2:** Implement pipeline alerts + env wiring in examples/pipeline.ts (`HORKOS_ALERT_WEBHOOK_URL` etc.).
- [ ] **Step 3:** Implement quickstart; run it against a fresh local Anvil (forge artifacts built) — expect `QUICKSTART OK` + printed IDs; run all sdk suites.
- [ ] **Step 4:** Commit `feat: near-cap webhook alerts + one-command SDK quickstart`.

### Task 3: Integration (controller)

- [ ] Merge both workstreams; run everything (forge, sdk all suites, dashboard build+verify).
- [ ] Deploy-prep docs (LICENSE/SECURITY.md/CONTRIBUTING.md/README refresh) committed.
- [ ] Anvil smoke: dashboard wizard creation flow cannot be click-tested headlessly — verify logic via tests + manual dev-server check note in report; quickstart rerun green.
- [ ] Push branch, fast-forward main (user merge commands if sandbox blocks), verify remote.

## Self-review

Spec coverage: wizard→T1, network home→T1, alerts→T2, quickstart→T2, deploy-prep→T3. Parallel-safe: T1 dashboard-only, T2 sdk-only (package.json only in T2). Review Focus items map to T1 validator tests, T2 alert tests, T1 degrade-to-hints behavior.
