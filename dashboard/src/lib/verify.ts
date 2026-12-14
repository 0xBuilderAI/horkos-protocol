/**
 * verify.ts — client-side receipt verification (spec §5.4 / D4).
 *
 * Everything here is recomputed locally from the receipt fields in the
 * export file. No hash, root, or proof served by an untrusted receipts
 * file is taken on trust beyond being *checked*: the leaf is rebuilt from
 * the receipt, folded through the supplied proof, and compared to the
 * batch root. A tampered receipt therefore fails even if every other byte
 * of the file is attacker-controlled.
 *
 * These functions mirror, byte for byte:
 *  - v2 receipt hashing: Task 2 `hashComplianceReceiptV2` — the v1
 *    `encodePacked` field order with the token fields
 *    (`tokenIn: address`, `tokenAmount: uint256`, `tokenOut: address`)
 *    inserted immediately before the trailing `valid: bool`.
 *  - sorted-pair hashing: `ComplianceAnchor.verifyInclusion`
 *    (contracts/src/ComplianceAnchor.sol) — smaller child first.
 */
import { encodePacked, getAddress, keccak256, type Hex } from "viem";
import type { ComplianceReceiptV2, ReceiptExportEntry } from "./types";

/**
 * Recompute a v2 receipt leaf hash locally. Field order is canonical —
 * never reorder (see sdk/src/receipts.ts v1 order + spec §5.3).
 */
export function hashReceiptV2Local(r: ComplianceReceiptV2): Hex {
  return keccak256(
    encodePacked(
      [
        "uint256", // policyId
        "address", // owner
        "address", // agent
        "address", // targetContract
        "bytes4", // functionSelector
        "uint256", // valueWei
        "uint256", // nonce
        "bytes32", // intentHash
        "address", // registry
        "uint256", // chainId
        "bytes32", // executedTxHash
        "uint256", // blockNumber
        "uint256", // timestamp
        "address", // tokenIn        (v2, before `valid`)
        "uint256", // tokenAmount    (v2)
        "address", // tokenOut       (v2)
        "bool", // valid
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

/** Sorted-pair keccak256 — mirrors ComplianceAnchor.verifyInclusion exactly. */
export function hashPairLocal(a: Hex, b: Hex): Hex {
  const [lo, hi] = BigInt(a) < BigInt(b) ? [a, b] : [b, a];
  return keccak256(encodePacked(["bytes32", "bytes32"], [lo, hi]));
}

/** Fold `leaf` through `proof` (sorted pairs) and compare against `root`. */
export function verifyInclusionLocal(leaf: Hex, proof: Hex[], root: Hex): boolean {
  let computed = leaf;
  for (const sibling of proof) computed = hashPairLocal(computed, sibling);
  return computed.toLowerCase() === root.toLowerCase();
}

export type ReceiptVerification =
  | { ok: true; leaf: Hex }
  | { ok: false; leaf: Hex | null; reason: string };

/**
 * Verify one export entry end-to-end: rebuild the leaf from the receipt
 * itself (never trusting a supplied hash), then check inclusion against
 * the entry's batch root. Fails closed when there is no anchored root.
 */
export function verifyReceiptLocal(entry: ReceiptExportEntry): ReceiptVerification {
  let leaf: Hex;
  try {
    leaf = hashReceiptV2Local(entry.receipt);
  } catch (err) {
    return { ok: false, leaf: null, reason: `malformed receipt: ${String(err)}` };
  }
  if (!entry.batchRoot) {
    return { ok: false, leaf, reason: "no batch root (not anchored)" };
  }
  if (!Array.isArray(entry.proof)) {
    return { ok: false, leaf, reason: "missing inclusion proof" };
  }
  const ok = verifyInclusionLocal(leaf, entry.proof, entry.batchRoot);
  return ok
    ? { ok: true, leaf }
    : { ok: false, leaf, reason: "leaf recomputed from receipt does not fold to batch root (tampered or wrong proof/root)" };
}
