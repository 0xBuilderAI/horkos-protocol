/**
 * demo.ts — end-to-end Phase 1 flow (no funds move):
 *   1. agent session key signs an Intent (createSignedIntent)
 *   2. verifier recovers signer, reads PolicyRegistry on Base Sepolia,
 *      re-checks every rule, simulates validateIntent, emits a proof receipt
 *
 * Env (see sdk/.env.example):
 *   AGENT_SESSION_PRIVATE_KEY  0x… scoped session key (NOT an owner key)
 *   HORKOS_REGISTRY_ADDRESS      deployed PolicyRegistry on Base Sepolia
 *   HORKOS_POLICY_ID             policy id whose agent == session key above
 *   HORKOS_TARGET_CONTRACT       allowlisted target for that policy
 *   HORKOS_RPC_URL               optional (default https://sepolia.base.org)
 *
 * Run after deploying contracts + creating/funding a policy:
 *   cd sdk && npm install && npm run demo
 */
import { encodeFunctionData, parseEther, type Address, type Hex } from "viem";
import { createSignedIntent, toSmallestUnit } from "../src/agent-sdk";
import { HorkosVerifier } from "../src/verifier";

const erc20Abi = [
  {
    type: "function",
    name: "transfer",
    stateMutability: "nonpayable",
    inputs: [
      { name: "to", type: "address" },
      { name: "amount", type: "uint256" },
    ],
    outputs: [{ name: "", type: "bool" }],
  },
] as const;

function requireEnv(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`Missing env ${name} — see sdk/.env.example`);
  return v;
}

async function main() {
  const registry = requireEnv("HORKOS_REGISTRY_ADDRESS") as Address;
  const sessionPrivateKey = requireEnv("AGENT_SESSION_PRIVATE_KEY") as Hex;
  const policyId = BigInt(requireEnv("HORKOS_POLICY_ID"));
  const target = requireEnv("HORKOS_TARGET_CONTRACT") as Address;

  // Agent side: build calldata + a signed intent. Zero native value here —
  // this models a token transfer call; the policy limits are still checked
  // against `value` (0), and Phase-2 modules decode the token amount.
  const calldata = encodeFunctionData({
    abi: erc20Abi,
    functionName: "transfer",
    args: ["0x000000000000000000000000000000000000dEaD", toSmallestUnit("1.5", 6)],
  });

  const signed = await createSignedIntent({
    sessionPrivateKey,
    chainId: 84532, // Base Sepolia
    verifyingContract: registry,
    policyId,
    targetContract: target,
    calldata,
    value: parseEther("0"),
  });
  console.log("SignedIntent:", JSON.stringify(signed, (_k, v) => (typeof v === "bigint" ? v.toString() : v), 2));

  // Verifier side: permissionless, holds no key.
  const verifier = new HorkosVerifier({
    registryAddress: registry,
    rpcUrl: process.env.HORKOS_RPC_URL,
  });
  const proof = await verifier.verify(signed);
  console.log("ProofOfCompliance:", JSON.stringify(proof, (_k, v) => (typeof v === "bigint" ? v.toString() : v), 2));

  if (!proof.valid) {
    console.error("REJECTED:", proof.reasons.join(" | "));
    process.exitCode = 1;
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
