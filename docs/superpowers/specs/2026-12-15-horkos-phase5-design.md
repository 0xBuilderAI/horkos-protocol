# Horkos Phase 5 Design — Fleet Accountability, Strategy Guardrails, Privacy Extension

**Status:** approved direction 2026-12-15 (user: "implement these using /superpowers")
**Author:** 0xBuilderAI · **Extends:** Phases 1–4 (`85d1198` main, `horkos-frontend` dashboard v3)

## Intent and why

Phases 1–4 built the primitive (policy-bound intents), evidence (anchored receipts),
and cryptographic proof (ZK attestation) layers. Phase 5 makes them a *product* in the
ranked order chosen from the five-direction brainstorm:

1. **Fleet accountability first** — the revenue-adjacent wedge: one owner/DAO overseeing
   many agents, near-cap visibility, and a one-click governance report assembled from
   anchored receipts. Buyers for treasury oversight already pay (Safe Pro, Coinshift).
2. **Strategy guardrails second** — cheap, pattern-cloned modules: time windows,
   slippage floors, oracle pauses. Shipped as a template library, not research.
3. **Privacy tier third** — extend the existing circuit to swap intents and add a
   hosted-prover service in the private repo. Gated by fleet demand; public trail
   remains the default, privacy is the opt-in premium tier. MCP ceremony remains a
   pre-mainnet gate (unchanged from Phase 4 D10).

## Goals / non-goals / anti-goals

**Goals:** fleet home aggregating an owner's policies with health flags; governance
report generator (markdown from anchored receipts + proofs); three new veto-only
modules with full tests; swap-scope circuit v2 + hosted prover endpoint (private repo)
with regenerated public verifier; Sepolia-ready deploy script for new modules.
**Non-goals:** marketplace/escrow (Phase 6), x402 control plane, wallet-connect policy
creation wizard, alerts transport beyond in-dashboard flags (webhooks later),
production ceremony, mainnet deployment.
**Anti-goals:** any module that can loosen core rules; any fleet/report feature that
asks users to trust the dashboard server over onchain data; privacy mode becoming
default; circuit/prover sources entering the public repo.

## Constraints

Core `PolicyRegistry` unchanged. Modules veto-only, one-shot owner-only config
(established pattern). Public repo MIT/open-core; prover/circuit private.
All commits `0xBuilderAI <horkosprotocol@proton.me>`, no trailers. Base Sepolia target.

## Approaches considered

A) **Fleet-first sequence (CHOSEN)** — revenue-adjacent wedge, then cheap modules,
then privacy extension pulled by demand. B) Privacy-first — rejected: longest sales
cycle, crowded (Aperture/Nulth), delays the revenue wedge. C) Marketplace-first —
rejected: cold-start + completion-oracle problem unsolved by receipts alone.

## Success criteria

Fleet view + report generator tested; 3 new modules tested (forge suite green);
swap circuit fixture verifies against regenerated verifier (or fallback documented);
hosted prover endpoint answers a real proof over HTTP locally; dashboard builds;
full suites green; pushed to main via branch.
