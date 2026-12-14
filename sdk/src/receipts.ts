/**
 * receipts.ts — Horkos Phase 2 compliance receipts + Merkle anchoring.
 *
 * Enforcement is commoditizing (ERC-7710 caveat enforcers, wallet-vendor
 * policy engines). Horkos' defensible asset is the *evidence layer*: a
 * canonical, tamper-evident record that a specific intent complied with a
 * specific policy — portable across wallets, vendors and chains, and shaped
 * to plug into agent reputation/validation registries (ERC-8004-style).
 *
 * Receipt lifecycle: verifier proves compliance offchain → receipt is hashed
 * → receipts are batched into a Merkle tree → the root is anchored onchain
 * (ComplianceAnchor.sol). Anyone can later verify: receipt hash + inclusion
 * proof + anchored root + the intent signature inside the receipt.
 *
 * SECURITY NOTE: anchoring proves existence-at-a-time, not validity. A
 * receipt is only meaningful together with (a) its inclusion proof against
 * an anchored root, and (b) a valid agent signature over the intent it
 * references. Never trust a bare receipt hash from an interested party.
 */
import {
  encodePacked,
  getAddress,
  keccak256,
  type Account,
  type Address,
  type Chain,
  type Hex,
  type Transport,
  type WalletClient,
} from "viem";
import { complianceAnchorAbi } from "./abi";

// ---------------------------------------------------------------------------
// Receipts
// ---------------------------------------------------------------------------

export interface ComplianceReceipt {
  policyId: string; // decimal string (JSON-safe bigint)
  owner: Address;
  agent: Address; // session-key signer
  targetContract: Address;
  functionSelector: Hex; // bytes4
  /** Native value in wei, decimal string. For token calls this is "0";
   *  the token amount belongs in the receipt's module journal (Phase 2.1). */
  valueWei: string;
  nonce: string;
  intentHash: Hex; // EIP-712 digest the agent signed
  registry: Address;
  chainId: number;
  executedTxHash: Hex;
  blockNumber: string;
  /** Unix seconds when the verifier ran — the journal's claimed time.
   *  The ANCHOR timestamp (onchain) is the trustworthy one. */
  timestamp: number;
  valid: boolean;
}

/** Canonical receipt hash. Field order is part of the spec — never reorder. */
export function hashComplianceReceipt(r: ComplianceReceipt): Hex {
  return keccak256(
    encodePacked(
      [
        "uint256", "address", "address", "address", "bytes4", "uint256",
        "uint256", "bytes32", "address", "uint256", "bytes32", "uint256", "uint256", "bool",
      ],
      [
        BigInt(r.policyId),
        getAddress(r.owner),
        getAddress(r.agent),
        getAddress(r.targetContract),
        r.functionSelector,
        BigInt(r.valueWei),
        BigInt(r.nonce),
        r.intentHash,
        getAddress(r.registry),
        BigInt(r.chainId),
        r.executedTxHash,
        BigInt(r.blockNumber),
        BigInt(r.timestamp),
        r.valid,
      ],
    ),
  );
}

// ---------------------------------------------------------------------------
// Merkle tree (sorted-pair hashing — mirrors ComplianceAnchor.verifyInclusion)
// ---------------------------------------------------------------------------

export function hashPair(a: Hex, b: Hex): Hex {
  const [lo, hi] = BigInt(a) < BigInt(b) ? [a, b] : [b, a];
  return keccak256(encodePacked(["bytes32", "bytes32"], [lo, hi]));
}

export class ComplianceMerkleTree {
  readonly leaves: Hex[];
  private readonly layers: Hex[][];

  constructor(receipts: ComplianceReceipt[]) {
    if (receipts.length === 0) throw new RangeError("cannot build a Merkle tree over zero receipts");
    this.leaves = receipts.map(hashComplianceReceipt);
    this.layers = [this.leaves];
    while (this.layers[this.layers.length - 1]!.length > 1) {
      const prev = this.layers[this.layers.length - 1]!;
      const next: Hex[] = [];
      for (let i = 0; i < prev.length; i += 2) {
        // Odd leaf out is duplicated (standard, and what tests anchor against).
        next.push(hashPair(prev[i]!, prev[i + 1] ?? prev[i]!));
      }
      this.layers.push(next);
    }
  }

  get root(): Hex {
    return this.layers[this.layers.length - 1]![0]!;
  }

  getProof(index: number): Hex[] {
    if (index < 0 || index >= this.leaves.length) throw new RangeError(`index ${index} out of range`);
    const proof: Hex[] = [];
    let idx = index;
    for (let level = 0; level < this.layers.length - 1; level++) {
      const layer = this.layers[level]!;
      const sibling = idx % 2 === 0 ? layer[idx + 1] ?? layer[idx]! : layer[idx - 1]!;
      proof.push(sibling);
      idx = Math.floor(idx / 2);
    }
    return proof;
  }
}

export function verifyInclusion(leaf: Hex, proof: Hex[], root: Hex): boolean {
  let computed = leaf;
  for (const sibling of proof) computed = hashPair(computed, sibling);
  return computed === root;
}

// ---------------------------------------------------------------------------
// Anchoring
// ---------------------------------------------------------------------------

export interface AnchorBatchResult {
  txHash: Hex;
  root: Hex;
  receiptCount: number;
}

/** Anchor a batch root onchain. Permissionless — any funded wallet may submit. */
export async function anchorBatch(params: {
  walletClient: WalletClient<Transport, Chain, Account>;
  anchorAddress: Address;
  tree: ComplianceMerkleTree;
}): Promise<AnchorBatchResult> {
  const txHash = await params.walletClient.writeContract({
    account: params.walletClient.account,
    chain: params.walletClient.chain,
    address: params.anchorAddress,
    abi: complianceAnchorAbi,
    functionName: "submitBatch",
    args: [params.tree.root, BigInt(params.tree.leaves.length)],
  });
  return { txHash, root: params.tree.root, receiptCount: params.tree.leaves.length };
}

// ---------------------------------------------------------------------------
// Agent compliance score — transparent, deterministic (no ML, no black box).
// This is a *reputation signal*, not a proof: it summarizes anchored receipt
// history. Formula is intentionally simple so anyone can recompute it:
//   up to 50 pts for volume (5 pts/receipt, capped)
//   up to 30 pts for target diversity (10 pts/distinct target, capped)
//   up to 20 pts for value moved (thresholds on total wei)
//   any invalid receipt caps the score at 49 ("proven violation" penalty)
// ---------------------------------------------------------------------------

export interface AgentScore {
  score: number; // 0–100
  receiptCount: number;
  invalidCount: number;
  distinctTargets: number;
  totalValueWei: string;
}

export function computeAgentScore(receipts: ComplianceReceipt[]): AgentScore {
  const valid = receipts.filter((r) => r.valid);
  const invalidCount = receipts.length - valid.length;
  const targets = new Set(valid.map((r) => getAddress(r.targetContract).toLowerCase()));
  const total = valid.reduce((sum, r) => sum + BigInt(r.valueWei), 0n);

  let score = Math.min(50, valid.length * 5) + Math.min(30, targets.size * 10);
  if (total >= 10n ** 18n) score += 20;
  else if (total >= 10n ** 17n) score += 10;
  else if (total > 0n) score += 5;
  if (invalidCount > 0) score = Math.min(score, 49);

  return {
    score: Math.min(100, Math.max(0, score)),
    receiptCount: valid.length,
    invalidCount,
    distinctTargets: targets.size,
    totalValueWei: total.toString(),
  };
}
