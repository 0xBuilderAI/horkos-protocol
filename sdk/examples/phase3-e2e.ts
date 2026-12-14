/**
 * phase3-e2e.ts — Phase 3 acceptance test (local Anvil only).
 *
 * Full loop: owner creates policy + funds registry → agent-signed approve
 * (owner opted in via selector restrictions) → SwapGuard configured →
 * pipeline starts watching → agent-signed swap executes through the
 * allowance-enforcing mock router → indexer journals it → scheduler anchors
 * the batch → inclusion proof verifies against the anchored root →
 * ERC-8004 validation evidence submitted to a mock registry.
 *
 * Env: HORKOS_RPC_URL (default http://127.0.0.1:8545),
 *   REGISTRY_ADDRESS, ANCHOR_ADDRESS, TOKEN_IN, TOKEN_OUT, ROUTER_ADDRESS,
 *   SWAP_GUARD_ADDRESS, VALIDATION_REGISTRY_ADDRESS,
 *   OWNER_PRIVATE_KEY, AGENT_SESSION_PRIVATE_KEY (Anvil #0/#1 keys).
 * See README "Phase 3 local E2E" for the deploy/setup commands.
 */
import { existsSync, readFileSync } from "node:fs";
import {
  createPublicClient,
  createWalletClient,
  encodeFunctionData,
  getAddress,
  http,
  parseAbiItem,
  parseEventLogs,
  type Address,
  type Hex,
} from "viem";
import { mnemonicToSeedSync } from "@scure/bip39"; // via viem's deps; example-only
import { HDKey, mnemonicToAccount, privateKeyToAccount } from "viem/accounts";
import { anvil } from "viem/chains";
import { createSignedIntent } from "../src/agent-sdk";
import { policyRegistryAbi } from "../src/abi";
import { buildValidationEvidence, getValidationStatus, submitValidationRequest } from "../src/erc8004";
import { FileReceiptJournal, startPipeline } from "../src/pipeline";
import { ComplianceMerkleTree, hashComplianceReceiptV2, verifyInclusion } from "../src/receipts";

const swapGuardAbi = [
  {
    type: "function", name: "configurePolicy", stateMutability: "nonpayable",
    inputs: [
      { name: "policyId", type: "uint256" }, { name: "router", type: "address" },
      { name: "tokenIn", type: "address" }, { name: "maxInPerTx", type: "uint256" },
      { name: "maxInPerDay", type: "uint256" }, { name: "outputAllowlistEnabled", type: "bool" },
      { name: "weth", type: "address" },
    ],
    outputs: [],
  },
] as const;

const mockTokenAbi = [
  { type: "function", name: "mint", stateMutability: "nonpayable", inputs: [{ name: "to", type: "address" }, { name: "amount", type: "uint256" }], outputs: [] },
  { type: "function", name: "balanceOf", stateMutability: "view", inputs: [{ name: "account", type: "address" }], outputs: [{ type: "uint256" }] },
] as const;

const routerAbi = [
  {
    type: "function", name: "swapExactTokensForTokens", stateMutability: "nonpayable",
    inputs: [
      { name: "amountIn", type: "uint256" }, { name: "amountOutMin", type: "uint256" },
      { name: "path", type: "address[]" }, { name: "to", type: "address" }, { name: "deadline", type: "uint256" },
    ],
    outputs: [{ name: "amounts", type: "uint256[]" }],
  },
] as const;

function env(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`Missing env ${name}`);
  return v;
}

async function main() {
  const rpcUrl = process.env.HORKOS_RPC_URL ?? "http://127.0.0.1:8545";
  const registry = getAddress(env("REGISTRY_ADDRESS")) as Address;
  const anchor = getAddress(env("ANCHOR_ADDRESS")) as Address;
  const tokenIn = getAddress(env("TOKEN_IN")) as Address;
  const tokenOut = getAddress(env("TOKEN_OUT")) as Address;
  const router = getAddress(env("ROUTER_ADDRESS")) as Address;
  const swapGuard = getAddress(env("SWAP_GUARD_ADDRESS")) as Address;
  const validationRegistry = getAddress(env("VALIDATION_REGISTRY_ADDRESS")) as Address;

  // Keys via env, or derived from a (test-only) mnemonic — no key literals in code.
  const mnemonic = process.env.MNEMONIC;
  const owner = process.env.OWNER_PRIVATE_KEY
    ? privateKeyToAccount(process.env.OWNER_PRIVATE_KEY as Hex)
    : mnemonicToAccount(mnemonic!, { path: "m/44'/60'/0'/0/0" });
  const agent = process.env.AGENT_SESSION_PRIVATE_KEY
    ? privateKeyToAccount(process.env.AGENT_SESSION_PRIVATE_KEY as Hex)
    : mnemonicToAccount(mnemonic!, { path: "m/44'/60'/0'/0/1" });
  const agentKey: Hex = process.env.AGENT_SESSION_PRIVATE_KEY
    ? (process.env.AGENT_SESSION_PRIVATE_KEY as Hex)
    : (`0x${Buffer.from(HDKey.fromMasterSeed(mnemonicToSeedSync(mnemonic!)).derive("m/44'/60'/0'/0/1").privateKey!).toString("hex")}` as Hex);
  const publicClient = createPublicClient({ chain: anvil, transport: http(rpcUrl) });
  const ownerWallet = createWalletClient({ account: owner, chain: anvil, transport: http(rpcUrl) });

  // ---- setup: policy + funding + approve recipe (spec D2) ----
  const createHash = await ownerWallet.writeContract({
    address: registry, abi: policyRegistryAbi, functionName: "createPolicy",
    args: [agent.address, 10n ** 18n, 10n ** 18n, [tokenIn, router], BigInt(Math.floor(Date.now() / 1000) + 30 * 86400)],
  });
  const createReceipt = await publicClient.waitForTransactionReceipt({ hash: createHash });
  const created = parseEventLogs({
    abi: policyRegistryAbi, logs: createReceipt.logs,
    eventName: "PolicyCreated",
  })[0] as unknown as { args: { policyId: bigint } };
  const policyId = created.args.policyId;
  console.log("policyId:", policyId.toString());

  await ownerWallet.writeContract({ address: registry, abi: policyRegistryAbi, functionName: "deposit", args: [policyId], value: 10n ** 18n });
  await ownerWallet.writeContract({
    address: registry, abi: policyRegistryAbi, functionName: "setSelectorRestrictionsEnabled",
    args: [policyId, tokenIn, true],
  });
  await ownerWallet.writeContract({
    address: registry, abi: policyRegistryAbi, functionName: "setSelectorAllowed",
    args: [policyId, tokenIn, "0x095ea7b3", true],
  });

  // Agent-signed approve (dangerous selector, owner explicitly opted in above)
  const approveCalldata = encodeFunctionData({
    abi: [{ type: "function", name: "approve", stateMutability: "nonpayable", inputs: [{ name: "spender", type: "address" }, { name: "amount", type: "uint256" }], outputs: [{ type: "bool" }] }] as const,
    functionName: "approve",
    args: [router, 100_000_000n],
  });
  const approveIntent = await createSignedIntent({
    sessionPrivateKey: agentKey,
    chainId: anvil.id, verifyingContract: registry, policyId,
    targetContract: tokenIn, calldata: approveCalldata, value: 0n, nonce: 1n,
    allowDangerousSelector: true,
  });
  await publicClient.waitForTransactionReceipt({
    hash: await ownerWallet.writeContract({
      address: registry, abi: policyRegistryAbi, functionName: "verifyAndExecuteIntent",
      args: [approveIntent.intent, approveIntent.signature],
    }),
  });
  console.log("approve executed via registry ✓");

  // SwapGuard attach + configure (recipient locked to owner by design, D1)
  await ownerWallet.writeContract({ address: registry, abi: policyRegistryAbi, functionName: "addPolicyModule", args: [policyId, swapGuard] });
  await ownerWallet.writeContract({
    address: swapGuard, abi: swapGuardAbi, functionName: "configurePolicy",
    args: [policyId, router, tokenIn, 100_000_000n, 150_000_000n, false, tokenOut],
  });
  await ownerWallet.writeContract({ address: tokenIn, abi: mockTokenAbi, functionName: "mint", args: [registry, 10_000_000_000n] });
  await ownerWallet.writeContract({ address: tokenOut, abi: mockTokenAbi, functionName: "mint", args: [router, 10_000_000_000n] });

  // ---- pipeline: journal + indexer + scheduler (auto-anchor, batchSize 1) ----
  const journalPath = process.env.PHASE3_JOURNAL ?? "/tmp/horkos-phase3-journal.jsonl";
  const { rmSync } = await import("node:fs");
  rmSync(journalPath, { force: true });
  const exportPath = "/tmp/horkos-phase3-export.json";
  const journal = new FileReceiptJournal(journalPath);
  await journal.load();
  const pipeline = startPipeline({
    publicClient, registryAddress: registry, journal,
    anchorAddress: anchor, walletClient: ownerWallet,
    batchSize: 1, maxAgeSeconds: 3600, confirmations: 1,
    tickIntervalMs: 500, exportPath,
  });
  console.log("pipeline started ✓");

  // ---- agent swap intent (to == owner, per D1) ----
  const swapCalldata = encodeFunctionData({
    abi: routerAbi, functionName: "swapExactTokensForTokens",
    args: [60_000_000n, 59_000_000n, [tokenIn, tokenOut], owner.address, BigInt(Math.floor(Date.now() / 1000) + 3600)],
  });
  const swapIntent = await createSignedIntent({
    sessionPrivateKey: agentKey,
    chainId: anvil.id, verifyingContract: registry, policyId,
    targetContract: router, calldata: swapCalldata, value: 0n, nonce: 2n,
  });
  const outBefore = await publicClient.readContract({ address: tokenOut, abi: mockTokenAbi, functionName: "balanceOf", args: [owner.address] });
  const swapHash = await ownerWallet.writeContract({
    address: registry, abi: policyRegistryAbi, functionName: "verifyAndExecuteIntent",
    args: [swapIntent.intent, swapIntent.signature],
  });
  await publicClient.waitForTransactionReceipt({ hash: swapHash });
  const outAfter = await publicClient.readContract({ address: tokenOut, abi: mockTokenAbi, functionName: "balanceOf", args: [owner.address] });
  console.log("owner tokenOut delta:", (outAfter - outBefore).toString());
  if (outAfter - outBefore !== 59_000_000n) throw new Error("swap payout mismatch");

  // ---- wait for anchored journal entry for the swap tx ----
  const deadline = Date.now() + 30_000;
  let entry;
  while (Date.now() < deadline) {
    const all = await journal.list();
    entry = all.find((e) => e.receipt.executedTxHash.toLowerCase() === swapHash.toLowerCase());
    if (entry?.status === "anchored") break;
    await new Promise((r) => setTimeout(r, 500));
  }
  if (!entry || entry.status !== "anchored") throw new Error(`swap receipt not anchored (entry=${JSON.stringify(entry)})`);
  pipeline.stop();
  console.log("swap receipt anchored ✓ batchRoot:", entry.batchRoot, "index:", entry.batchIndex);

  // ---- verify inclusion against the anchored root (recomputed leaf) ----
  const leaf = hashComplianceReceiptV2(entry.receipt);
  if (!entry.proof || !verifyInclusion(leaf, entry.proof, entry.batchRoot!)) throw new Error("inclusion proof failed");
  if (!existsSync(exportPath)) throw new Error("export file missing");
  const exported = JSON.parse(readFileSync(exportPath, "utf8"));
  const exportedSwap = exported.receipts.find((r: any) => r.receipt.executedTxHash.toLowerCase() === swapHash.toLowerCase());
  if (!exportedSwap || exportedSwap.proof.length !== entry.proof.length) throw new Error("export proof mismatch");
  console.log("inclusion + export verified ✓ tokenAmount:", entry.receipt.tokenAmount);
  if (entry.receipt.tokenAmount !== "60000000") throw new Error("swap tokenAmount not decoded into receipt");

  // ---- ERC-8004 validation evidence submission (batchSize 1 → root == leaf) ----
  const tree = new ComplianceMerkleTree([entry.receipt]);
  const evidence = buildValidationEvidence({ tree, agentId: 77n, validatorAddress: owner.address });
  await publicClient.waitForTransactionReceipt({
    hash: await submitValidationRequest({ walletClient: ownerWallet, validationRegistry, evidence }),
  });
  const status = await getValidationStatus({ publicClient, validationRegistry, agentId: 77n, validatorAddress: owner.address });
  console.log("ERC-8004 validation submitted ✓ requestHash:", evidence.requestHash, "status:", JSON.stringify(status));

  console.log("PHASE3 E2E OK");
}

main().catch((e) => { console.error(e); process.exit(1); });
