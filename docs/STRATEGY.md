# Horkos — Research Notes, Moat & IP Strategy (Phase 2)

*How we avoid building a commodity, and what we build instead.*

## 1. What the landscape actually looks like (2026 checks)

**Limit enforcement is being commoditized — fast.**
- **ERC-7710** standardizes wallet delegations with *caveat enforcers*: contracts that gate
  redemption on target/method limits, token-transfer caps, frequency limits, time windows.
  MetaMask's delegation framework already ships built-ins for exactly our Phase 1 feature set.
- **Turnkey** runs a deny-by-default policy engine inside secure enclaves (recipient, amount,
  function, allowlists, time windows, quorums) — but the key and rules live with a trusted provider.
- **Coinbase AgentKit / CDP** enforces per-order and rolling-24h USD spend limits server-side
  for agent wallets — again, centralized custody and opaque enforcement.
- Smart-account session keys (ZeroDev/Pimlico/Biconomy stacks) cover scoped keys on ERC-4337.

Conclusion: *"session key with spend limits"* will be a wallet checkbox within a product cycle.
A clone of Phase 1 takes a competent team a weekend. **Enforcement is not the moat.**

**Where the valuable, un-owned layer is:**
Trust must become *portable evidence*. A DAO, marketplace, auditor or regulator should be able
to verify "this agent acted within that policy" without trusting any wallet vendor's database.
Adjacent standards are forming exactly here: **ERC-8004** (agent identity, reputation and
validation registries; live on mainnet; designed to compose with x402 payment proofs), and
**x402** machine-payment rails whose settlements need compliance evidence attached.

**ZK proving of compliance is buildable now**, in layers:
- **Noir + `eth-proofs`**: prove EVM account/storage reads against a state root — the right
  tool for *stateless policy arithmetic* (value ≤ caps, target in allowlist, deadline, nonce
  freshness) over committed policy/intent inputs.
- **SP1 / Risc0 zkVMs**: better for *stateful/EVM-execution* proofs (re-executing or
  storage-proving arbitrary chains), at heavier proving cost.
- Working prototypes exist for circuit-enforced session policies (Circom/Groth16 demos) and
  privacy-preserving compliance frameworks — i.e., the technique is proven, productization
  and distribution are the open race.

## 2. The moat stack (strongest first)

1. **Anchored receipt history (data network effect).** Every anchored batch makes the
   registry more valuable and harder to fork: an evaluator trusts the log with *history*.
   A clone starts at zero receipts. This is the moat we start growing in Phase 2.
2. **Distribution/integrations.** Being the default compliance layer inside one major agent
   framework or wallet is worth more than any code. Target order: agent frameworks →
   DAO tooling → hosted-wallet ecosystems.
3. **Trademark (the actual IP).** "Horkos" wordmark + logo: file trademark in relevant
   classes (software/SaaS/financial services) early in launch markets. Code can be copied;
   confusingly-similar brands legally cannot. (Not legal advice — file with counsel.)
4. **Proprietary prover + scoring (source-available, not open).** Circuit optimization,
   proving speed/cost, and the reputation-scoring service are trade-secret/hosted assets.
   Open-sourcing enforcement maximizes adoption; keeping the *prover* closed is the
   standard open-core split that preserves a business.
5. **Audit & security track record.** A clean audit of the immutable core is a barrier
   moneyed users actually pay for; clones inherit none of it.

**What NOT to rely on:** code secrecy (contracts must be public to be trusted), patents
(slow, disclosure-heavy, weakly enforceable for protocols), or the Phase 1 feature list.

## 3. Open-core boundary (decided)

| Layer | License posture | Why |
|---|---|---|
| `PolicyRegistry`, modules, `ComplianceAnchor` (contracts) | Open (MIT) | Trust requires transparency; adoption = standard status |
| Agent SDK + verifier (TS) | Open (MIT) | Distribution; developers integrate freely |
| Receipt schema + Merkle anchoring | Open spec | Interop with ERC-8004-style registries is the point |
| ZK prover service, scoring/reputation engine, hosted indexer | **Proprietary / source-available** | This is the business + trade secret |

## 4. Phase plan

**Phase 2 (this commit) — evidence layer + ERC-20 enforcement**
- `ERC20SpendModule` (Phase-2 calldata post-hook): per-token per-tx/per-day caps decoded
  from calldata in smallest units; closes the `value == 0` transfer loophole properly.
- `ComplianceAnchor`: permissionless Merkle-root anchoring of receipt batches on Base.
- `receipts.ts`: canonical receipt hashing, sorted-pair Merkle trees/proofs matching the
  anchor contract, transparent deterministic agent scoring v1.
- Receipt schema is designed to be submitted as validation evidence / reputation signals
  to ERC-8004-style registries without redesign.

**Phase 3 — ZK Proof of Compliance (the headline)**
- Noir circuit: public inputs = policy commitment hash, intent hash, anchored/state root;
  private inputs = policy fields, allowlist Merkle path, spend-window state.
  Proves: signer-bound intent ∧ value ≤ per-tx ∧ cumulative ≤ per-day ∧ target allowlisted
  ∧ not expired ∧ nonce fresh — *without revealing the policy* where privacy is wanted.
- SP1/Risc0 reserved for cross-chain storage proofs (policy living on another chain).
- Hosted prover = first revenue surface (per-proof fee / enterprise tier).

**Phase 4 — distribution**
- One reference integration (agent framework or DAO treasury), public dashboard over the
  anchored log ("watch any agent render its euthyna"), ERC-8004 registry interop,
  independent audit, then mainnet.

## 5. Beachhead customer

DAOs/sub-treasuries delegating to agents first: they already need public accountability,
feel the pain today, and their receipts become the reference corpus that seeds the
reputation graph. Consumer "agent mode" wallets second; enterprise audit third.

---
*Sources consulted during research: ERC-7710 (ercs.ethereum.org/ERCS/erc-7710),
MetaMask delegation framework docs, Turnkey policy engine, Coinbase CDP agent docs,
Noir `eth-proofs`, SP1/Risc0 zk-state-proofs, Hyli proving-composition docs, ERC-8004/x402
integration notes. Verify regulatory/trademark specifics with counsel before launch.*
