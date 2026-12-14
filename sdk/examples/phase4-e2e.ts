/**
 * phase4-e2e.ts — Phase 4 acceptance test (local Anvil only).
 *
 * Loop: owner creates policy + registers ZK commitment (asset-keyed, D5/D7) →
 * agent-signed ERC-20 transfer executes through the core registry → local
 * private prover generates a Groth16 proof for that receipt → binding is
 * recomputed offchain from the executed tx (D11) → proof submitted to
 * ZKComplianceVerifier (real generated verifier) → spend state advances →
 * replay reverts → second transfer + chained proof succeeds.
 *
 * Env: REGISTRY_ADDRESS, COMMITMENTS_ADDRESS, ZK_VERIFIER_ADDRESS,
 *   TOKEN_ADDRESS, [MNEMONIC (test-only, default Anvil) | OWNER_PRIVATE_KEY +
 *   AGENT_SESSION_PRIVATE_KEY], PROVER_CMD (default:
 *   node /Users/bharath/horkos-prover/scripts/prove-stdin.mjs — private repo).
 */
import { mnemonicToSeedSync } from "@scure/bip39";
import { buildPoseidon } from "circomlibjs";
import {
  createPublicClient,
  createWalletClient,
  encodeFunctionData,
  getAddress,
  http,
  parseEventLogs,
  type Address,
  type Hex,
} from "viem";
import { HDKey, mnemonicToAccount, privateKeyToAccount } from "viem/accounts";
import { anvil } from "viem/chains";
import { createSignedIntent } from "../src/agent-sdk";
import { policyCommitmentRegistryAbi, policyRegistryAbi, zkComplianceVerifierAbi } from "../src/abi";
import {
  computeAllowlistRoot,
  computeIntentCommitment,
  computeNullifier,
  computePolicyCommitment,
  computeSpendState,
  LocalProverClient,
  submitProof,
  type ProofRequest,
} from "../src/zk";

const tokenAbi = [
  { type: "function", name: "mint", stateMutability: "nonpayable", inputs: [{ name: "to", type: "address" }, { name: "amount", type: "uint256" }], outputs: [] },
  { type: "function", name: "balanceOf", stateMutability: "view", inputs: [{ name: "account", type: "address" }], outputs: [{ type: "uint256" }] },
  {
    type: "function", name: "transfer", stateMutability: "nonpayable",
    inputs: [{ name: "to", type: "address" }, { name: "amount", type: "uint256" }],
    outputs: [{ type: "bool" }],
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
  const commitmentsAddr = getAddress(env("COMMITMENTS_ADDRESS")) as Address;
  const zkVerifier = getAddress(env("ZK_VERIFIER_ADDRESS")) as Address;
  const token = getAddress(env("TOKEN_ADDRESS")) as Address;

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

  const CAP_TX = 100_000_000n;
  const CAP_DAY = 150_000_000n;
  const SALT_POLICY = 12345n;
  const SALT_STATE = 6789n;
  const SALT_NULLIFIER = 424242n;
  const RECIPIENT: Address = "0x2222222222222222222222222222222222222222";
  const ALLOWLIST: Address[] = [
    "0x0000000000000000000000000000000000001000",
    "0x0000000000000000000000000000000000001001",
    "0x0000000000000000000000000000000000001002",
    RECIPIENT,
  ];
  const ALLOW_INDEX = 3;

  // Poseidon path for allowlist index (mirrors computeAllowlistRoot exactly)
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
  if (("0x" + level[0]!.toString(16).padStart(64, "0")) !== allowlistRoot) {
    throw new Error("local allowlist path root != computeAllowlistRoot");
  }

  // ---- policy + commitment registration (D7 snapshot taken onchain) ----
  const expiry = BigInt(Math.floor(Date.now() / 1000) + 30 * 86400);
  const createHash = await ownerWallet.writeContract({
    address: registry, abi: policyRegistryAbi, functionName: "createPolicy",
    args: [agent.address, 10n ** 18n, 10n ** 18n, [token], expiry],
  });
  const createReceipt = await publicClient.waitForTransactionReceipt({ hash: createHash });
  const policyId = (
    parseEventLogs({ abi: policyRegistryAbi, logs: createReceipt.logs, eventName: "PolicyCreated" })[0] as unknown as {
      args: { policyId: bigint };
    }
  ).args.policyId;
  const policyRaw = (await publicClient.readContract({
    address: registry, abi: policyRegistryAbi, functionName: "getPolicy", args: [policyId],
  })) as unknown as { windowStart?: bigint };
  const windowStart = policyRaw.windowStart!;
  stateLog(`policy ${policyId} created, windowStart=${windowStart}`);

  const policyCommitment = await computePolicyCommitment({
    capPerTx: CAP_TX, capPerDay: CAP_DAY, expiry, asset: token, saltPolicy: SALT_POLICY,
  });
  const initialState = await computeSpendState({
    policyId, asset: token, windowStart, spent: 0n, saltState: SALT_STATE,
  });
  await ownerWallet.writeContract({
    address: commitmentsAddr,
    abi: policyCommitmentRegistryAbi,
    functionName: "registerCommitment",
    args: [policyId, token, policyCommitment, allowlistRoot, initialState],
  });
  await ownerWallet.writeContract({
    address: token, abi: tokenAbi, functionName: "mint", args: [registry, 10_000_000_000n],
  });
  stateLog("commitment registered + registry funded ✓");

  const prover = new LocalProverClient({
    command: ["node", process.env.PROVER_CMD ?? "/Users/bharath/horkos-prover/scripts/prove-stdin.mjs"],
  });

  async function transferAndProve(nonce: bigint, amount: bigint, spentBefore: bigint) {
    const calldata = encodeFunctionData({
      abi: tokenAbi, functionName: "transfer", args: [RECIPIENT, amount],
    });
    const signed = await createSignedIntent({
      sessionPrivateKey: agentKey, chainId: anvil.id, verifyingContract: registry,
      policyId, targetContract: token, calldata, value: 0n, nonce,
    });
    const txHash = await ownerWallet.writeContract({
      address: registry, abi: policyRegistryAbi, functionName: "verifyAndExecuteIntent",
      args: [signed.intent, signed.signature],
    });
    const receipt = await publicClient.waitForTransactionReceipt({ hash: txHash });
    const block = await publicClient.getBlock({ blockNumber: receipt.blockNumber });
    const nowTs = Number(block.timestamp);
    stateLog(`transfer nonce=${nonce} executed tx=${txHash} at ${nowTs}`);

    const req: ProofRequest = {
      policy: {
        capPerTx: CAP_TX, capPerDay: CAP_DAY, expiry, asset: token, saltPolicy: SALT_POLICY,
        windowStart, spentBefore, saltState: SALT_STATE, nullifierSalt: SALT_NULLIFIER,
      },
      intent: signed.intent,
      allowlistPath: { index: ALLOW_INDEX, siblings },
      nowTs,
    };
    const { proof, publicSignals } = await prover.generateProof(req);
    // D11 binding: recompute Poseidon intent commitment from the executed tx fields.
    const recomputed = await computeIntentCommitment({
      policyId, target: RECIPIENT, functionSelector: signed.intent.functionSelector,
      calldataPayload: signed.intent.calldataPayload, value: signed.intent.value,
      deadline: signed.intent.timestamp, nonce,
    });
    const sig2Hex = "0x" + BigInt(publicSignals[2]!).toString(16).padStart(64, "0");
    if (recomputed.toLowerCase() !== sig2Hex.toLowerCase()) {
      throw new Error(`intent commitment mismatch: recomputed ${recomputed} != signal2 ${sig2Hex}`);
    }
    const expectedNullifier = await computeNullifier({ policyId, nonce, nullifierSalt: SALT_NULLIFIER });
    if (("0x" + BigInt(publicSignals[3]!).toString(16).padStart(64, "0")) !== expectedNullifier.toLowerCase()) {
      throw new Error("nullifier signal mismatch");
    }
    stateLog(`proof generated + intent binding recomputed ✓ (nonce=${nonce})`);

    const submitHash = await submitProof({
      walletClient: ownerWallet, verifierAddress: zkVerifier,
      policyId, asset: token, nonce, proof, publicSignals,
    });
    await publicClient.waitForTransactionReceipt({ hash: submitHash });
    const expectedAfter = await computeSpendState({
      policyId, asset: token, windowStart, spent: spentBefore + amount, saltState: SALT_STATE,
    });
    const onchainState = await publicClient.readContract({
      address: zkVerifier, abi: zkComplianceVerifierAbi, functionName: "currentSpendState",
      args: [policyId, token],
    });
    if (onchainState.toLowerCase() !== expectedAfter.toLowerCase()) {
      throw new Error(`state mismatch: chain=${onchainState} expected=${expectedAfter}`);
    }
    stateLog(`proof submitted ✓ state advanced to spent=${spentBefore + amount}`);
    return { proof, publicSignals, submitHash };
  }

  function stateLog(msg: string) { console.log(msg); }

  const first = await transferAndProve(7n, 60_000_000n, 0n);

  // Replay of the first proof must revert (state advanced / nullifier used).
  let replayReverted = false;
  try {
    await submitProof({
      walletClient: ownerWallet, verifierAddress: zkVerifier,
      policyId, asset: token, nonce: 7n, proof: first.proof, publicSignals: first.publicSignals,
    });
  } catch { replayReverted = true; }
  if (!replayReverted) throw new Error("replay was not rejected");
  stateLog("replay rejected ✓");

  await transferAndProve(8n, 60_000_000n, 60_000_000n);

  const recipientBal = await publicClient.readContract({
    address: token, abi: tokenAbi, functionName: "balanceOf", args: [RECIPIENT],
  });
  if (recipientBal !== 120_000_000n) throw new Error(`recipient balance ${recipientBal} != 120000000`);
  console.log("PHASE4 E2E OK");
}

main().catch((e) => { console.error(e); process.exit(1); });
