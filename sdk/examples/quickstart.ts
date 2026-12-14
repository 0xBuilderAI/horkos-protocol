/**
 * quickstart.ts — one-command Horkos demo against a local Anvil chain:
 *
 *   deploy PolicyRegistry + ComplianceAnchor (Foundry artifacts)
 *   → create a policy for the agent (recipient allowlisted, 1 ETH caps)
 *   → deposit 0.5 ETH → agent signs a 0.1 ETH intent to the recipient
 *   → relayer executes it through the registry → prints IDs + QUICKSTART OK
 *
 * Prereqs:
 *   1. Anvil running (default http://127.0.0.1:8545; override HORKOS_RPC_URL)
 *   2. Contract artifacts built: `forge build` inside contracts/
 *      (this script tells you if they are missing — it never dumps a stack)
 *
 * Accounts are derived from the well-known public Anvil/hardhat mnemonic
 * (indices 0=owner/relayer, 1=agent, 2=recipient) — no key literals, and
 * these accounts hold nothing but freshly-minted test ETH. Never use this
 * mnemonic outside a local throwaway chain.
 *
 * Run:  cd sdk && npm install && npm run quickstart
 *   (start Anvil first in another terminal: `anvil`)
 */
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  createPublicClient,
  createWalletClient,
  http,
  parseEther,
  toHex,
  type Abi,
  type Address,
  type Hex,
} from "viem";
import { mnemonicToAccount } from "viem/accounts";
import { anvil } from "viem/chains";
import { createSignedIntent } from "../src/agent-sdk";
import { policyRegistryAbi } from "../src/abi";

const ANVIL_MNEMONIC = "test test test test test test test test test test test junk";

interface ForgeArtifact {
  abi: Abi;
  bytecode: { object: Hex } | Hex;
}

function artifactBytecode(artifact: ForgeArtifact): Hex {
  return typeof artifact.bytecode === "string" ? artifact.bytecode : artifact.bytecode.object;
}

async function loadArtifact(path: string, label: string): Promise<ForgeArtifact> {
  if (!existsSync(path)) {
    throw new Error(
      `Missing ${label} artifact at ${path} — run \`forge build\` in contracts/ first ` +
        `(cd ../contracts && forge build), then re-run the quickstart`,
    );
  }
  return JSON.parse(await readFile(path, "utf8")) as ForgeArtifact;
}

async function main() {
  const rpcUrl = process.env.HORKOS_RPC_URL ?? "http://127.0.0.1:8545";
  const here = dirname(fileURLToPath(import.meta.url));
  const registryArtifact = await loadArtifact(
    join(here, "../../contracts/out/PolicyRegistry.sol/PolicyRegistry.json"),
    "PolicyRegistry",
  );
  const anchorArtifact = await loadArtifact(
    join(here, "../../contracts/out/ComplianceAnchor.sol/ComplianceAnchor.json"),
    "ComplianceAnchor",
  );

  const owner = mnemonicToAccount(ANVIL_MNEMONIC, { addressIndex: 0 });
  const agent = mnemonicToAccount(ANVIL_MNEMONIC, { addressIndex: 1 });
  const recipient = mnemonicToAccount(ANVIL_MNEMONIC, { addressIndex: 2 });

  const publicClient = createPublicClient({ chain: anvil, transport: http(rpcUrl) });
  let chainId: number;
  let latestTimestamp: bigint;
  try {
    chainId = await publicClient.getChainId();
    latestTimestamp = (await publicClient.getBlock({ blockTag: "latest" })).timestamp;
  } catch {
    throw new Error(
      `Could not reach Anvil at ${rpcUrl} — start it first (e.g. run \`anvil\` in another terminal), ` +
        `or point HORKOS_RPC_URL at a running local chain`,
    );
  }

  const ownerWallet = createWalletClient({ account: owner, chain: anvil, transport: http(rpcUrl) });
  const deploy = async (artifact: ForgeArtifact): Promise<Address> => {
    const hash = await ownerWallet.deployContract({
      abi: artifact.abi,
      bytecode: artifactBytecode(artifact),
    });
    const receipt = await publicClient.waitForTransactionReceipt({ hash });
    if (!receipt.contractAddress) throw new Error(`deployment ${hash} produced no contract address`);
    return receipt.contractAddress;
  };

  const registry = await deploy(registryArtifact);
  const anchor = await deploy(anchorArtifact);
  console.log(`PolicyRegistry:    ${registry}`);
  console.log(`ComplianceAnchor:  ${anchor}`);

  // Policy: agent may spend up to 1 ETH per tx / per day, only to recipient.
  const expiry = latestTimestamp + 30n * 24n * 3600n;
  const createArgs = [
    agent.address,
    parseEther("1"),
    parseEther("1"),
    [recipient.address],
    expiry,
  ] as const;
  const { result: policyId } = await publicClient.simulateContract({
    account: owner.address,
    address: registry,
    abi: policyRegistryAbi,
    functionName: "createPolicy",
    args: createArgs,
  });
  const createHash = await ownerWallet.writeContract({
    address: registry,
    abi: policyRegistryAbi,
    functionName: "createPolicy",
    args: createArgs,
  });
  await publicClient.waitForTransactionReceipt({ hash: createHash });
  console.log(`Policy created:    #${policyId} for agent ${agent.address}`);

  const depositHash = await ownerWallet.writeContract({
    address: registry,
    abi: policyRegistryAbi,
    functionName: "deposit",
    args: [policyId],
    value: parseEther("0.5"),
  });
  await publicClient.waitForTransactionReceipt({ hash: depositHash });
  console.log("Deposited:         0.5 ETH into the policy");

  // Agent signs a 0.1 ETH intent to the recipient; the owner relays it
  // (execution is authorized by the agent signature, not msg.sender).
  const agentPrivateKey = agent.getHdKey().privateKey;
  if (!agentPrivateKey) throw new Error("could not derive the agent key from the mnemonic");
  const signed = await createSignedIntent({
    sessionPrivateKey: toHex(agentPrivateKey),
    chainId,
    verifyingContract: registry,
    policyId,
    targetContract: recipient.address,
    calldata: "0x", // plain ETH transfer to the recipient EOA
    value: parseEther("0.1"),
    nonce: 1n,
  });
  const before = await publicClient.getBalance({ address: recipient.address });
  const execHash = await ownerWallet.writeContract({
    address: registry,
    abi: policyRegistryAbi,
    functionName: "verifyAndExecuteIntent",
    args: [signed.intent, signed.signature],
  });
  await publicClient.waitForTransactionReceipt({ hash: execHash });
  const after = await publicClient.getBalance({ address: recipient.address });
  if (after - before !== parseEther("0.1")) {
    throw new Error(`recipient balance delta ${after - before} != 0.1 ETH after execution`);
  }
  console.log(`Intent executed:   0.1 ETH → ${recipient.address} (tx ${execHash})`);
  console.log(`Dashboard:         #/agent/${policyId}`);
  console.log("QUICKSTART OK");
}

main().catch((e) => {
  console.error(`quickstart failed: ${e instanceof Error ? e.message : String(e)}`);
  process.exit(1);
});
