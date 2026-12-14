# Contributing

## Setup

Contracts (Foundry):
```bash
cd contracts && forge build && forge test
```

SDK (TypeScript):
```bash
cd sdk && npm install && npm run typecheck
npm run test:receipts && npm run test:pipeline && npm run test:zk && npm run test:report
```

Dashboard:
```bash
cd dashboard && npm install && npm run build && npm run test-verify
```

All of the above also run in CI (`.github/workflows/ci.yml`) on every push/PR.

## Conventions

- **No admin/backdoor patterns** in contracts: no owner-only global setters, no
  proxies/upgrades, no pause switches. Modules may only veto (tighten), and
  only a policy's own owner may configure their own policy (one-shot).
- **Immutable configs:** policy limits and module configs are set once; change
  = revoke/supersede as a new public transaction.
- **Smallest units only** for amounts (wei / token smallest units). Never float
  math in TS amount handling — strings in, bigint out (`toSmallestUnit`).
- **Tests with behavior changes:** Foundry tests for contracts, tsx assert
  suites for SDK/dashboard logic. Keep existing suites green.
- **Commits:** conventional-ish subjects (`feat:`, `fix:`, `docs:`); keep
  commits scoped per workstream. No secrets, keys, or `.env` files ever
  (see `.env.example`).

## Local end-to-end checks

- SDK examples: `local-e2e.ts` (Phase 1 loop), `phase3-e2e.ts`, `phase4-e2e.ts`
  (ZK loop, needs the private prover repo), `quickstart.ts` (one-command demo).
- Start Anvil first (`anvil`), deploy with the `DeployPhase*.s.sol` scripts.

## Security

See `SECURITY.md` — please report vulnerabilities privately, never as issues.
