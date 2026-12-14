# Security Policy

## Status

Horkos is **pre-production**. Contracts target Base Sepolia (testnet). No external
audit has been completed yet, and the Groth16 verifier uses a **dev ceremony**
(throwaway trusted setup) — it must not be deployed to mainnet or trusted with
real funds until the production MPC ceremony and an external audit are done.

## Reporting a vulnerability

Please report privately — do not open a public issue for security flaws.

- Email: **horkosprotocol@proton.me** (PGP on request)
- Include: affected contract/file, impact (funds at risk, bypass of policy
  limits, proof forgery, privacy leak), and a minimal proof-of-concept
  (Foundry test preferred).

We aim to acknowledge within 72 hours and to coordinate disclosure with you.
Good-faith research following this policy is welcome; no legal action will be
taken against researchers who follow it.

## Scope

In scope:
- `contracts/src/**` — PolicyRegistry, modules, ComplianceAnchor, ZK contracts
- `sdk/src/**` — signing, verification, pipeline, receipts
- `dashboard/**` — verification logic (client-side proof checks)

Out of scope: third-party dependencies, testnet faucet/RPC infra, issues in
the vendored minimal forge-std shim under `contracts/lib/` (dev-only; swap in
pinned upstream forge-std before production builds).

## Safe defaults

- Never reuse a deployed testnet policy's parameters for mainnet value.
- Session keys are scoped credentials: treat them like API keys, rotate via
  new policies, and never fund a policy beyond what its limits allow losing.
