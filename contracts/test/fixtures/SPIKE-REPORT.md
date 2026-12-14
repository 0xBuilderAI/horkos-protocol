# ZK Circuit Spike Report — metrics summary (Phase 4 Task 1)

**Date:** 2026-12-15 · **Status:** spike complete, variant B adopted for public artifacts (see Decision)
**Full report:** private repo `/Users/bharath/horkos-prover/SPIKE-REPORT.md` (local-only, never pushed)
**Dev setup:** ⚠️ DEV SETUP — NOT PRODUCTION CEREMONY (throwaway; spec D10)

## Locked public signals (9, in order)

`0 policyCommitment · 1 allowlistRoot · 2 intentHash · 3 nullifier · 4 spendStateBefore ·
5 spendStateAfter · 6 nowTs · 7 asset · 8 nonce`

Commitments: `policyCommitment = Poseidon(capPerTx, capPerDay, expiry, asset, saltPolicy)`;
`spendState = Poseidon(policyId, asset, windowStart, spent, saltState)`;
`nullifier = Poseidon(policyId, nonce, nullifierSalt)`; allowlist = depth-8 indexed
(not sorted) Poseidon tree, leaf `Poseidon(address)`, empty slots `Poseidon(0)`.
Scope: native (`amount == value`) + ERC20 `transfer`/`transferFrom` only, calldata ≤ 256 bytes.

## Variant A — keccak struct hash in-circuit (224-byte abi.encode of 7 Intent fields)

| Metric | Value |
|---|---|
| Non-linear constraints | **629,394** (linear 12,396; wires 641,461) |
| Keccak256Fixed(224B) alone | 306,880 non-linear (~153,440 per Keccak-f1600 permutation) |
| Compile time | ~20 s |
| Witness generation (JS/WASM calcwit) | ~1.0 s |
| Groth16 prove | **not measured** — needs a 2^20 powers-of-tau (none available locally; generation was blocked by this environment's permission classifier). Constraints alone fail the gate. |

Verdict: **25× over the 25,000-constraint spike gate.** Not adopted.

## Variant B — Poseidon intent commitment (adopted for these artifacts)

Signal 2 becomes `intentHash = Poseidon(policyId, target, selector,
Poseidon(words[8]), value, deadline, nonce)` where `words[k]` is the k-th 32-byte
big-endian chunk of zero-padded calldata.

| Metric | Value |
|---|---|
| Non-linear constraints | **6,964** (linear 6,047; wires 12,946) |
| Compile time | ~2.6 s |
| Witness generation | ~0.3 s wall (incl. process start) |
| Prove (snarkjs WASM, this machine) | **1,249 ms** |
| Prove (rapidsnark native binary) | **~207 ms** wall |
| Local verify (snarkjs) | 49 ms — PASS |
| Onchain verify gas (Anvil, generated verifier) | **271,055** (direct `eth_estimateGas`); 270,771 receipt `gasUsed` via a temporary harness tx |

Spike gate (spec §6: prove ≤ 2 s, verify ≤ 500k gas): **PASS** on both provers.
Base Sepolia gas is Task 4's measurement; Anvil was used here per Task 1 instructions.

## Decision

Variant A exceeds the 25,000-constraint gate by ~25× (measured, not estimated), so
**variant B is the spike output used for `GeneratedGroth16Verifier.sol` and
`zk-test-vector.json`**. This changes signal 2's semantics (Poseidon intent commitment
instead of keccak struct hash) — flagging loudly per plan: if the controller prefers
exact keccak binding despite cost, variant A circuit is preserved in the private repo
(`circuits/compliance_a.circom`, sha256 `4147bb84…`) and only the verifier/fixture swap.

## Binding notes for Tasks 2–3 integrators

1. **Variant B intent binding (adopted):** the wrapper must recompute
   `Poseidon7(policyId, target, selector, Poseidon8(words), value, deadline, nonce)`
   from the submitted intent (selector = first 4 calldata bytes; words = 32-byte BE
   chunks of zero-padded calldata) and compare to public signal 2. Exact formula and
   canonical values: `zk-test-vector.json`.
2. **Struct-hash definition deviation (variant A only):** the spike's 224-byte
   `abi.encode(policyId, target, selector, calldataHash, value, deadline, nonce)`
   omits the EIP-712 `INTENT_TYPEHASH` word present in `PolicyRegistry._hashIntent`
   (256-byte encoding). Canonical full-EIP-712 struct hash for the test vector:
   `0x46d79d6a2c32892c47ce8c4940bec736abac9d6a5f10a70376b8cccb6436f853`
   (vs 224-byte variant A: `0x1814c59ea9546d64f4d407fa71502a97af92a1dc2e99839d36988387cfc7d4ef`).
   If variant A is ever adopted, decide this definition explicitly against Task 2.
3. **Field reduction (variant A only):** a keccak256 output exceeds the BN254 scalar
   field in ~81% of cases; the public signal carries the value mod Fr, so a wrapper
   must compare `structHash % Fr`. (The canonical vector happens to be < Fr.)
   Variant B is immune — Poseidon outputs are field elements by construction.
4. **Dev ceremony:** phase-1 = snarkjs test fixture `powersOfTau15_final.ptau`
   (power 15); phase-2 = `zkey new` + one local contribute. Throwaway, dev only.

## Canonical test vector (variant B fixture)

policyId=1, asset=`0x1111…1111`, target=`0x2222…2222` (allowlist index 3, depth 8),
amount=60000000, selector=`transfer 0xa9059cbb`, value=0, nonce=7, nowTs=1700000000,
deadline=nowTs+3600, capPerTx=100000000, capPerDay=150000000, spentBefore=0,
windowStart=nowTs−3600, expiry=nowTs+2592000, salts 12345 / 6789 / 424242.
Public signals + proof + witness inputs: `zk-test-vector.json` (proof verified locally
with snarkjs and onchain on Anvil; tampered-signal call returns false).
