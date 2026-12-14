# Horkos Phase 6 Design — Feature Sprint (pre-deploy product quality)

**Status:** approved 2026-12-15 (user picked approach B) · **Author:** 0xBuilderAI
**Extends:** Phase 5 (`9a1dfaa` on `2026-12-15-horkos-phase5`)

## Intent

Tomorrow: Base Sepolia deployment. Today: close the four highest-value product gaps so
what deploys is a usable system, not a demo — owner onboarding without cast, a network
home that shows life without typing an address, near-cap alerting in the pipeline, and
a one-command developer quickstart. No new contracts except none at all: this phase is
frontend + SDK/pipeline only (deploy scripts and modules already exist).

## Scope (locked)

1. **Policy-creation wizard (dashboard)** — injected-wallet connect (window.ethereum,
   no new deps; viem wallet client), validated form (agent, per-tx/per-day ETH caps
   via parseEther, targets list, expiry days), `createPolicy` tx, optional deposit,
   success → loads the new policy (`#/agent/<id>`). Clear states: no wallet, wrong
   input, tx pending, errors surfaced verbatim-short.
2. **Network home (dashboard)** — protocol totals from chain reads (policyCount,
   anchor batchCount/totalReceiptsAnchored, best-effort independently) + latest-10
   policies enumeration (descending IDs, click-to-load). Degrades to hints when
   registry/anchor unset or RPC down.
3. **Near-cap alerts (sdk pipeline)** — after anchoring, per affected policy read
   spent/cap from the registry; ≥85% (configurable) → POST JSON webhook
   `{event:"near_cap", policyId, spent, cap, percent, timestamp}`; 1h per-policy
   cooldown (configurable); webhook failures never break anchoring. Env:
   `HORKOS_ALERT_WEBHOOK_URL`, `HORKOS_ALERT_THRESHOLD_PERCENT`, `HORKOS_ALERT_COOLDOWN_MS`.
4. **SDK quickstart** — `sdk/examples/quickstart.ts` + `npm run quickstart`: assumes
   local Anvil, deploys registry+anchor from Foundry artifacts (`contracts/out/…`,
   instructs `forge build` if missing), creates a policy, executes one agent intent,
   prints IDs + dashboard hash. Mnemonic-derived Anvil accounts (no key literals).
5. **Deploy-prep (controller)** — LICENSE (MIT), SECURITY.md, CONTRIBUTING.md,
   README refresh (current-phase heading, accurate limits), branch hygiene.

## Non-goals

Circuit changes, new modules, hosted prover, wallet creation/onboarding beyond
injected provider, alerts transport beyond generic webhook POST, PDF reports.

## Success criteria

Wizard creates a policy against Anvil from the dashboard build (manual/Agent-verified
via build + logic tests); network home stats render from reads; alert fires once per
cooldown in pipeline tests (fake fetch + stub reads); quickstart runs green on Anvil
end-to-end; all prior suites green; committed + pushed, ready for tomorrow's deploy.
