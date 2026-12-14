/**
 * local-e2e.ts — full loop against a local Anvil chain:
 *   agent (session key) signs Intent → HorkosVerifier.verify() → relayer calls
 *   verifyAndExecuteIntent() → target balance increases.
 * This is the cross-language EIP-712 consistency test between
 * PolicyRegistry.sol and agent-sdk.ts.
 *
 * Prereqs (see README §5): anvil running, PolicyRegistry deployed, policy 1
 * created for the session-key address with TARGET allowlisted, funded.
 * Env: HORKOS_REGISTRY_ADDRESS, HORKOS_TARGET_CONTRACT,
 *      AGENT_SESSION_PRIVATE_KEY, HORKOS_RPC_URL (default http://127.0.0.1:8545),
 *      RELAYER_PRIVATE_KEY (default: anvil account #0, TEST ONLY)
 */
import { createPublicClient, createWalletClient, http, parseEther, type Address, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { anvil } from "viem/chains";
import { createSignedIntent } from "../src/agent-sdk";
import { HorkosVerifier } from "../src/verifier";
import { policyRegistryAbi } from "../src/abi";

function requireEnv(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`Missing env ${name}`);
  return v;
}

async function main() {
  const rpcUrl = process.env.HORKOS_RPC_URL ?? "http://127.0.0.1:8545";
  const registry = requireEnv("HORKOS_REGISTRY_ADDRESS") as Address;
  const target = requireEnv("HORKOS_TARGET_CONTRACT") as Address;
  const sessionPrivateKey = requireEnv("AGENT_SESSION_PRIVATE_KEY") as Hex;
  // Any funded account works as relayer (signature, not msg.sender, authorizes).
  const relayerKey = requireEnv("RELAYER_PRIVATE_KEY") as Hex;

  const signed = await createSignedIntent({
    sessionPrivateKey,
    chainId: anvil.id,
    verifyingContract: registry,
    policyId: 1n,
    targetContract: target,
    calldata: "0x", // plain value transfer to the target
    value: parseEther("0.1"),
    nonce: 12345n,
  });
  console.log("signer:", signed.signer);

  const verifier = new HorkosVerifier({ registryAddress: registry, chain: anvil, rpcUrl });
  const proof = await verifier.verify(signed);
  console.log("valid:", proof.valid);
  console.log("checks:", proof.checks.map((c) => `${c.name}=${c.ok}`).join(", "));
  if (!proof.valid) throw new Error(`verifier rejected: ${proof.reasons.join(" | ")}`);

  const publicClient = createPublicClient({ chain: anvil, transport: http(rpcUrl) });
  const relayer = privateKeyToAccount(relayerKey);
  const wallet = createWalletClient({ account: relayer, chain: anvil, transport: http(rpcUrl) });

  const before = await publicClient.getBalance({ address: target });
  const hash = await wallet.writeContract({
    address: registry,
    abi: policyRegistryAbi,
    functionName: "verifyAndExecuteIntent",
    args: [signed.intent, signed.signature],
  });
  await publicClient.waitForTransactionReceipt({ hash });
  const after = await publicClient.getBalance({ address: target });
  console.log(`target balance: ${before} -> ${after} (tx ${hash})`);
  if (after - before !== parseEther("0.1")) throw new Error("balance delta != 0.1 ether");
  console.log("E2E OK: TS signature accepted and executed by PolicyRegistry.sol");
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
