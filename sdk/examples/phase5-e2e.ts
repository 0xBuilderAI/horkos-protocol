/**
 * phase5-e2e.ts — Phase 5 privacy acceptance (local Anvil only).
 *
 * Loop: owner creates policy + registers native-asset ZK commitment →
 * agent-signed ETH-in swap executes through the core registry via the
 * allowance mock router → local private prover (swap-scope circuit C)
 * proves amount/cap/allowlist compliance → binding recomputed from the
 * executed tx → proof submitted, spend state advances → replay rejected →
 * second chained proof succeeds.
 *
 * Env: REGISTRY_ADDRESS, COMMITMENTS_ADDRESS, ZK_VERIFIER_ADDRESS,
 *   TOKEN_OUT_ADDRESS, ROUTER_ADDRESS, [MNEMONIC | OWNER/AGENT keys],
 *   PROVER_CMD (default: node /Users/bharath/horkos-prover/scripts/prove-stdin.mjs).
 */
import { mnemonicToSeedSync } from "@scure/bip39";
import { buildPoseidon } from "circomlibjs";
import { createPublicClient, createWalletClient, encodeFunctionData, getAddress, http, parseEventLogs, type Address, type Hex } from "viem";
import { HDKey, mnemonicToAccount, privateKeyToAccount } from "viem/accounts";
import { anvil } from "viem/chains";
import { createSignedIntent } from "../src/agent-sdk";
import { policyCommitmentRegistryAbi, policyRegistryAbi, zkComplianceVerifierAbi } from "../src/abi";
import {
  computeAllowlistRoot, computeIntentCommitment, computePolicyCommitment, computeSpendState,
  LocalProverClient, submitProof,
} from "../src/zk";

const routerAbi = [
  {
    type: "function", name: "swapExactETHForTokens", stateMutability: "payable",
    inputs: [
      { name: "amountOutMin", type: "uint256" }, { name: "path", type: "address[]" },
      { name: "to", type: "address" }, { name: "deadline", type: "uint256" },
    ],
    outputs: [{ name: "amounts", type: "uint256[]" }],
  },
] as const;
const ZERO_ADDRESS: Address = "0x0000000000000000000000000000000000000000";
const tokenAbi = [
  { type: "function", name: "mint", stateMutability: "nonpayable", inputs: [{ name: "to", type: "address" }, { name: "amount", type: "uint256" }], outputs: [] },
  { type: "function", name: "balanceOf", stateMutability: "view", inputs: [{ name: "account", type: "address" }], outputs: [{ type: "uint256" }] },
] as const;

function env(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`Missing env ${name}`);
  return v;
}

async function main() {
  const rpcUrl = process.env.HORKOS_RPC_URL ?? "http://127.0.0.1:8545";
  const registry = getAddress(env("REGISTRY_ADDRESS")) as Address;
  const commitmentsAddr = getAddress(env("COMMITMENTS_ADDRESS")) as Address;
  const zkVerifier = getAddress(env("ZK_VERIFIER_ADDRESS")) as Address;
  const tokenOut = getAddress(env("TOKEN_OUT_ADDRESS")) as Address;
  const router = getAddress(env("ROUTER_ADDRESS")) as Address;

  const mnemonic = process.env.MNEMONIC ?? "test test test test test test test test test test test junk";
  const owner = process.env.OWNER_PRIVATE_KEY
    ? privateKeyToAccount(process.env.OWNER_PRIVATE_KEY as Hex)
    : mnemonicToAccount(mnemonic, { path: "m/44'/60'/0'/0/0" });
  const agent = process.env.AGENT_SESSION_PRIVATE_KEY
    ? privateKeyToAccount(process.env.AGENT_SESSION_PRIVATE_KEY as Hex)
    : mnemonicToAccount(mnemonic, { path: "m/44'/60'/0'/0/1" });
  const agentKey: Hex = process.env.AGENT_SESSION_PRIVATE_KEY
    ? (process.env.AGENT_SESSION_PRIVATE_KEY as Hex)
    : (`0x${Buffer.from(HDKey.fromMasterSeed(mnemonicToSeedSync(mnemonic)).derive("m/44'/60'/0'/0/1").privateKey!).toString("hex")}` as Hex);

  const publicClient = createPublicClient({ chain: anvil, transport: http(rpcUrl) });
  const ownerWallet = createWalletClient({ account: owner, chain: anvil, transport: http(rpcUrl) });

  const AMOUNT = 60_000_000_000_000_000n; // 0.06 ETH in
  const CAP_TX = 100_000_000_000_000_000n; // 0.1 ETH
  const CAP_DAY = 150_000_000_000_000_000n; // 0.15 ETH
  const MIN_OUT = 55_000_000_000_000_000n;
  const WETH_DUMMY: Address = "0x0000000000000000000000000000000000002000";
  const ALLOWLIST: Address[] = [
    "0x0000000000000000000000000000000000001000",
    "0x0000000000000000000000000000000000001001",
    "0x0000000000000000000000000000000000001002",
    router,
  ];
  const ALLOW_INDEX = 3;

  // Allowlist Merkle path (mirrors computeAllowlistRoot: indexed Poseidon tree)
  const poseidon = await buildPoseidon();
  const P = (inputs: bigint[]): bigint => {
    const out: unknown = poseidon(inputs);
    return typeof out === "bigint" ? out : BigInt(poseidon.F.toObject(out));
  };
  const emptyLeaf = P([0n]);
  let level: bigint[] = [];
  for (let i = 0; i < 256; i++) level.push(i < ALLOWLIST.length ? P([BigInt(ALLOWLIST[i]!)]) : emptyLeaf);
  const siblings: Hex[] = [];
  for (let idx = ALLOW_INDEX; level.length > 1; idx = Math.floor(idx / 2)) {
    siblings.push(("0x" + level[idx % 2 === 0 ? idx + 1 : idx - 1]!.toString(16).padStart(64, "0")) as Hex);
    const next: bigint[] = [];
    for (let i = 0; i < level.length; i += 2) next.push(P([level[i]!, level[i + 1]!]));
    level = next;
  }
  const allowlistRoot = await computeAllowlistRoot(ALLOWLIST);
  if (("0x" + level[0]!.toString(16).padStart(64, "0")) !== allowlistRoot) throw new Error("allowlist path root mismatch");

  const expiry = BigInt(Math.floor(Date.now() / 1000) + 30 * 86400);
  const createHash = await ownerWallet.writeContract({
    address: registry, abi: policyRegistryAbi, functionName: "createPolicy",
    args: [agent.address, 10n ** 18n, 10n ** 18n, [router], expiry],
  });
  const createReceipt = await publicClient.waitForTransactionReceipt({ hash: createHash });
  const policyId = (
    parseEventLogs({ abi: policyRegistryAbi, logs: createReceipt.logs, eventName: "PolicyCreated" })[0] as unknown as { args: { policyId: bigint } }
  ).args.policyId;
  const policyRaw = (await publicClient.readContract({
    address: registry, abi: policyRegistryAbi, functionName: "getPolicy", args: [policyId],
  })) as unknown as { windowStart?: bigint };
  const windowStart = policyRaw.windowStart!;
  await ownerWallet.writeContract({
    address: registry, abi: policyRegistryAbi, functionName: "deposit", args: [policyId], value: 2n * 10n ** 17n,
  });

  const policyCommitment = await computePolicyCommitment({
    capPerTx: CAP_TX, capPerDay: CAP_DAY, expiry, asset: ZERO_ADDRESS, saltPolicy: 12345n,
  });
  const initialState = await computeSpendState({ policyId, asset: ZERO_ADDRESS, windowStart, spent: 0n, saltState: 6789n });
  await ownerWallet.writeContract({
    address: commitmentsAddr, abi: policyCommitmentRegistryAbi, functionName: "registerCommitment",
    args: [policyId, ZERO_ADDRESS, policyCommitment, allowlistRoot, initialState],
  });
  await ownerWallet.writeContract({ address: tokenOut, abi: tokenAbi, functionName: "mint", args: [router, 10n ** 20n] });
  console.log(`policy ${policyId} + native commitment registered ✓`);

  const prover = new LocalProverClient({ command: ["node", process.env.PROVER_CMD ?? "/Users/bharath/horkos-prover/scripts/prove-stdin.mjs"] });

  async function swapAndProve(nonce: bigint, spentBefore: bigint) {
    const deadline = BigInt(Math.floor(Date.now() / 1000) + 3600);
    const calldata = encodeFunctionData({
      abi: routerAbi, functionName: "swapExactETHForTokens",
      args: [MIN_OUT, [WETH_DUMMY, tokenOut], owner.address, deadline],
    });
    const signed = await createSignedIntent({
      sessionPrivateKey: agentKey, chainId: anvil.id, verifyingContract: registry,
      policyId, targetContract: router, calldata, value: AMOUNT, nonce,
    });
    const txHash = await ownerWallet.writeContract({
      address: registry, abi: policyRegistryAbi, functionName: "verifyAndExecuteIntent",
      args: [signed.intent, signed.signature],
    });
    const receipt = await publicClient.waitForTransactionReceipt({ hash: txHash });
    const block = await publicClient.getBlock({ blockNumber: receipt.blockNumber });
    const nowTs = Number(block.timestamp);
    console.log(`swap nonce=${nonce} executed at ${nowTs}`);

    const { proof, publicSignals } = await prover.generateProof({
      policy: {
        capPerTx: CAP_TX, capPerDay: CAP_DAY, expiry, asset: ZERO_ADDRESS, saltPolicy: 12345n,
        windowStart, spentBefore, saltState: 6789n, nullifierSalt: 424242n,
      },
      intent: signed.intent,
      allowlistPath: { index: ALLOW_INDEX, siblings },
      nowTs,
    });
    const recomputed = await computeIntentCommitment({
      policyId, target: router, functionSelector: signed.intent.functionSelector,
      calldataPayload: signed.intent.calldataPayload, value: signed.intent.value,
      deadline: signed.intent.timestamp, nonce,
    });
    const sig2 = "0x" + BigInt(publicSignals[2]!).toString(16).padStart(64, "0");
    if (recomputed.toLowerCase() !== sig2.toLowerCase()) throw new Error(`intent binding mismatch ${recomputed} != ${sig2}`);
    console.log(`swap proof generated + binding recomputed ✓ (nonce=${nonce})`);

    const submitHash = await submitProof({
      walletClient: ownerWallet, verifierAddress: zkVerifier,
      policyId, asset: ZERO_ADDRESS, nonce, proof, publicSignals,
    });
    await publicClient.waitForTransactionReceipt({ hash: submitHash });
    const expected = await computeSpendState({ policyId, asset: ZERO_ADDRESS, windowStart, spent: spentBefore + AMOUNT, saltState: 6789n });
    const onchain = await publicClient.readContract({
      address: zkVerifier, abi: zkComplianceVerifierAbi, functionName: "currentSpendState", args: [policyId, ZERO_ADDRESS],
    });
    if (onchain.toLowerCase() !== expected.toLowerCase()) throw new Error("spend state mismatch after submit");
    console.log(`proof submitted ✓ state → spent ${spentBefore + AMOUNT}`);
    return { proof, publicSignals };
  }

  const first = await swapAndProve(7n, 0n);
  let replayed = false;
  try {
    await submitProof({
      walletClient: ownerWallet, verifierAddress: zkVerifier,
      policyId, asset: ZERO_ADDRESS, nonce: 7n, proof: first.proof, publicSignals: first.publicSignals,
    });
  } catch { replayed = true; }
  if (!replayed) throw new Error("replay was not rejected");
  console.log("replay rejected ✓");

  await swapAndProve(8n, AMOUNT);

  const bal = await publicClient.readContract({ address: tokenOut, abi: tokenAbi, functionName: "balanceOf", args: [owner.address] });
  if (bal !== MIN_OUT * 2n) throw new Error(`owner tokenOut balance ${bal} != ${MIN_OUT * 2n}`);
  console.log("PHASE5 E2E OK");
}

main().catch((e) => { console.error(e); process.exit(1); });
