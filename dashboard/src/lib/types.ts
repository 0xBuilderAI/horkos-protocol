/**
 * types.ts — local mirrors of the locked Phase 3 export contract.
 *
 * These types intentionally duplicate the SDK shapes (plan Task 3:
 * "do not import sdk internals — mirror types locally"). Field names are
 * LOCKED by the plan's Interfaces block / spec §5.4 (D4) and are produced
 * by the pipeline exporter (Task 2) as `receipts-export.json`:
 *
 *   ReceiptExport {
 *     version: 2,
 *     receipts: [{
 *       receipt: { policyId, owner, agent, targetContract, functionSelector,
 *                  valueWei, nonce, intentHash, registry, chainId,
 *                  executedTxHash, blockNumber, timestamp, valid,
 *                  tokenIn, tokenAmount, tokenOut },
 *       status, batchRoot, batchIndex, leafIndex, proof[]
 *     }]
 *   }
 *
 * Do not rename fields here without changing the exporter too.
 */
import type { Address, Hex } from "viem";

/** Compliance receipt, v2 (token fields included). JSON-safe decimal strings. */
export interface ComplianceReceiptV2 {
  policyId: string;
  owner: Address;
  agent: Address;
  targetContract: Address;
  functionSelector: Hex; // bytes4
  valueWei: string;
  nonce: string;
  intentHash: Hex;
  registry: Address;
  chainId: number;
  executedTxHash: Hex;
  blockNumber: string;
  timestamp: number;
  valid: boolean;
  // v2 additions (zeros / "0" for non-token executions) — hashed before `valid`.
  tokenIn: Address;
  tokenAmount: string;
  tokenOut: Address;
}

export type ReceiptStatus = "pending" | "anchoring" | "anchored" | "orphaned";

export interface ReceiptExportEntry {
  receipt: ComplianceReceiptV2;
  status: ReceiptStatus;
  batchRoot: Hex | null;
  batchIndex: number | null;
  leafIndex: number | null;
  proof: Hex[];
}

/** Locked export contract (spec §5.4 / D4). */
export interface ReceiptExport {
  version: 2;
  receipts: ReceiptExportEntry[];
}

/** Mirrors `PolicyRegistry.getPolicy` tuple (contracts/src/PolicyRegistry.sol). */
export interface PolicyView {
  owner: Address;
  agent: Address;
  maxSpendPerTx: bigint;
  maxSpendPerDay: bigint;
  expiryTimestamp: bigint;
  windowStart: bigint;
  spentInWindow: bigint;
  revoked: boolean;
}

/** Mirrors `ComplianceAnchor.getBatch` tuple (contracts/src/ComplianceAnchor.sol). */
export interface BatchView {
  batchIndex: bigint;
  root: Hex;
  receiptCount: bigint;
  firstReceiptIndex: bigint;
  submitter: Address;
  timestamp: bigint;
}
