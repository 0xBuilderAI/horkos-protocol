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

export const ZERO_ADDRESS: Address = "0x0000000000000000000000000000000000000000";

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
  /** Phase 3 (v2): decoded token leg of the execution — the input token,
   *  the amount spent of it (smallest unit, decimal string), and the output
   *  token. Zeros/`"0"` for non-token (plain native) executions. */
  tokenIn: Address;
  tokenAmount: string;
  tokenOut: Address;
  valid: boolean;
}

/** Phase-2 receipt shape (pre-token-fields). v1 hashes stay reproducible
 *  forever via `hashComplianceReceipt`; never mutate the v1 encoding. */
export type ComplianceReceiptV1 = Omit<ComplianceReceipt, "tokenIn" | "tokenAmount" | "tokenOut">;

/** Canonical v1 receipt hash. Field order is part of the spec — never reorder. */
export function hashComplianceReceipt(r: ComplianceReceiptV1): Hex {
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

/**
 * Canonical v2 receipt hash: the v1 fields with the token leg
 * (tokenIn, tokenAmount, tokenOut) inserted before `valid`.
 * Field order is part of the spec — the dashboard's local verifier mirrors
 * this exact encoding. Never reorder.
 */
export function hashComplianceReceiptV2(r: ComplianceReceipt): Hex {
  return keccak256(
    encodePacked(
      [
        "uint256", "address", "address", "address", "bytes4", "uint256",
        "uint256", "bytes32", "address", "uint256", "bytes32", "uint256",
        "uint256", "address", "uint256", "address", "bool",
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
        getAddress(r.tokenIn),
        BigInt(r.tokenAmount),
        getAddress(r.tokenOut),
        r.valid,
      ],
    ),
  );
}

// ---------------------------------------------------------------------------
// Swap calldata decoding (mirrors SwapGuardModule selector/offset rules)
// ---------------------------------------------------------------------------

/** Exact-in V2-router selectors the pipeline can decode into a receipt's
 *  token leg. Offsets below are byte offsets into the full calldata
 *  (4-byte selector + ABI words), matching the contract module exactly. */
export const SWAP_SELECTORS = {
  swapExactTokensForTokens: "0x38ed1739",
  swapExactTokensForTokensSupportingFeeOnTransferTokens: "0x5c11d795",
  swapExactETHForTokens: "0x7ff36ab5",
  swapExactTokensForETH: "0x18cbafe5",
} as const;

export interface DecodedSwap {
  tokenIn: Address;
  tokenAmount: string; // smallest unit, decimal string
  tokenOut: Address;
  matched: boolean;
}

const UNMATCHED_SWAP: DecodedSwap = {
  tokenIn: ZERO_ADDRESS,
  tokenAmount: "0",
  tokenOut: ZERO_ADDRESS,
  matched: false,
};

/**
 * Decode the token leg of an exact-in router swap call.
 *
 * Layouts (word offsets from calldata start, selector = 4 bytes):
 *  - token-in selectors (`38ed1739`, `5c11d795`): amountIn@4,
 *    amountOutMin@36, pathOffset@68, to@100 — amountIn is word 1.
 *  - ETH-in (`7ff36ab5`): amountOutMin@4, pathOffset@36, to@68 —
 *    amountIn is the call's native `value`.
 *  - ETH-out (`18cbafe5`): amountIn@4, amountOutMin@36, pathOffset@68,
 *    to@100 — tokenOut is the last path element (WETH for a valid swap).
 *
 * `pathOffset` is an ABI dynamic offset relative to the first argument
 * word (byte 4); the path length word sits at `4 + pathOffset`, elements
 * follow. tokenIn = first path element, tokenOut = last path element.
 *
 * Fail-closed: any non-swap selector, short/truncated calldata, misaligned
 * or out-of-bounds path offset, or empty path returns zero fields with
 * `matched: false` — never a partial decode.
 */
export function decodeSwapCalldata(calldata: Hex, value: bigint): DecodedSwap {
  try {
    if (typeof calldata !== "string" || !calldata.startsWith("0x") || calldata.length < 10) return UNMATCHED_SWAP;
    const hex = calldata.slice(2).toLowerCase();
    if (hex.length % 2 !== 0 || !/^[0-9a-f]*$/.test(hex)) return UNMATCHED_SWAP;
    const byteLen = hex.length / 2;
    const selector = ("0x" + hex.slice(0, 8)) as Hex;

    const isEthIn = selector === SWAP_SELECTORS.swapExactETHForTokens;
    const isTokenIn =
      selector === SWAP_SELECTORS.swapExactTokensForTokens ||
      selector === SWAP_SELECTORS.swapExactTokensForTokensSupportingFeeOnTransferTokens;
    const isEthOut = selector === SWAP_SELECTORS.swapExactTokensForETH;
    if (!isEthIn && !isTokenIn && !isEthOut) return UNMATCHED_SWAP;

    const wordAt = (byteOffset: number): bigint | null => {
      const start = byteOffset * 2;
      if (start < 0 || start + 64 > hex.length) return null;
      return BigInt("0x" + hex.slice(start, start + 64));
    };
    const addressAt = (byteOffset: number): Address | null => {
      const start = byteOffset * 2;
      if (start < 0 || start + 64 > hex.length) return null;
      return getAddress(("0x" + hex.slice(start + 24, start + 64)) as Address);
    };

    // amountIn: word 1 for token-in/out, the native value for ETH-in.
    let tokenAmount: string;
    if (isEthIn) {
      tokenAmount = value.toString();
    } else {
      const amountIn = wordAt(4);
      if (amountIn === null) return UNMATCHED_SWAP;
      tokenAmount = amountIn.toString();
    }

    // Path: dynamic offset word, then length word, then elements.
    const pathOffsetWord = wordAt(isEthIn ? 36 : 68);
    if (pathOffsetWord === null) return UNMATCHED_SWAP;
    if (pathOffsetWord % 32n !== 0n || pathOffsetWord > BigInt(byteLen)) return UNMATCHED_SWAP;
    const pathStart = 4 + Number(pathOffsetWord); // byte offset of the length word
    const pathLen = wordAt(pathStart);
    if (pathLen === null || pathLen === 0n) return UNMATCHED_SWAP;
    // Every element must lie inside the calldata before we trust any of them.
    if (BigInt(pathStart + 32) + pathLen * 32n > BigInt(byteLen)) return UNMATCHED_SWAP;
    const count = Number(pathLen);
    const tokenIn = addressAt(pathStart + 32);
    const tokenOut = addressAt(pathStart + 32 + (count - 1) * 32);
    if (tokenIn === null || tokenOut === null) return UNMATCHED_SWAP;
    return { tokenIn, tokenAmount, tokenOut, matched: true };
  } catch {
    return UNMATCHED_SWAP;
  }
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

  constructor(
    receipts: readonly (ComplianceReceipt | ComplianceReceiptV1)[],
    hashFn: (r: never) => Hex = hashComplianceReceiptV2 as (r: never) => Hex,
  ) {
    if (receipts.length === 0) throw new RangeError("cannot build a Merkle tree over zero receipts");
    // A tree never mixes receipt versions: under the v2 hash every receipt
    // must carry the token leg; a mixed batch is a programming error, not
    // evidence anyone should anchor.
    const hasTokenLeg = (r: ComplianceReceipt | ComplianceReceiptV1): boolean =>
      "tokenIn" in r && "tokenAmount" in r && "tokenOut" in r;
    const legs = receipts.map(hasTokenLeg);
    if (legs.some(Boolean) && legs.some((l) => !l)) {
      throw new TypeError("mixed v1/v2 receipts: a Merkle tree never mixes receipt versions (missing tokenIn/tokenAmount/tokenOut)");
    }
    if (!legs[0] && (hashFn as (r: ComplianceReceipt) => Hex) === hashComplianceReceiptV2) {
      throw new TypeError("v1-shaped receipt (missing tokenIn/tokenAmount/tokenOut) under the v2 hash: pass hashComplianceReceipt explicitly for v1 trees");
    }
    this.leaves = receipts.map((r) => hashFn(r as never));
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

export function computeAgentScore(
  receipts: readonly (ComplianceReceipt | ComplianceReceiptV1)[],
): AgentScore {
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
