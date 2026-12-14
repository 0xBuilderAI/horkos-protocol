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
import { encodePacked, getAddress, isAddress, keccak256, type Address, type Hex } from "viem";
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

/* ------------------------------------------------------------------ */
/* ZK proof of compliance (Phase 4, spec §5.4 + §10/D5–D6)             */
/*                                                                     */
/* Locked proof JSON shape (produced by the TS prover client):        */
/*   { policyId, asset, nonce, policyCommitment, allowlistRoot,        */
/*     intentHash, nullifier, spendStateBefore, spendStateAfter,       */
/*     nowTs, proof: { a: [s,s], b: [[s,s],[s,s]], c: [s,s] } }       */
/* Proof points are decimal strings; bytes32 fields are hex strings.  */
/* Types are mirrored locally here — never imported from sdk/.        */
/* ------------------------------------------------------------------ */

/** BN254 scalar-field prime. Groth16 proof points must be below it. */
export const BN254_PRIME =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

export interface Groth16ProofDecimal {
  a: [string, string];
  b: [[string, string], [string, string]];
  c: [string, string];
}

/** Parsed/normalized ZK proof. uint fields normalized to decimal strings. */
export interface ZkProof {
  policyId: string;
  asset: Address;
  nonce: string;
  policyCommitment: Hex;
  allowlistRoot: Hex;
  intentHash: Hex;
  nullifier: Hex;
  spendStateBefore: Hex;
  spendStateAfter: Hex;
  nowTs: string;
  proof: Groth16ProofDecimal;
}

/** Thrown by the ZK proof parsers; `field` names the offending JSON field. */
export class ZkProofParseError extends Error {
  readonly field: string;
  constructor(field: string, message: string) {
    super(message);
    this.name = "ZkProofParseError";
    this.field = field;
  }
}

function parseFail(field: string, message: string): never {
  throw new ZkProofParseError(field, message);
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

const DECIMAL_UINT_RE = /^(0|[1-9][0-9]*)$/;
const BYTES32_RE = /^0x[0-9a-fA-F]{64}$/;

/** policyId / nonce / nowTs: decimal string (number accepted if a safe int). */
function parseUintField(v: unknown, field: string): string {
  if (typeof v === "string" && DECIMAL_UINT_RE.test(v)) return v;
  if (typeof v === "number" && Number.isSafeInteger(v) && v >= 0) return String(v);
  return parseFail(field, `${field}: expected a non-negative decimal integer string, got ${JSON.stringify(v)}`);
}

function parseBytes32Field(v: unknown, field: string): Hex {
  if (typeof v === "string" && BYTES32_RE.test(v)) return v.toLowerCase() as Hex;
  return parseFail(field, `${field}: expected a 0x-prefixed 32-byte hex string, got ${JSON.stringify(v)}`);
}

function parseProofPoint(v: unknown, field: string): string {
  // Locked shape: proof points are decimal strings. Numbers, hex strings,
  // signs, decimals, empty strings, and values >= the BN254 prime are all
  // rejected here, at parse time — a tampered point never reaches the RPC.
  if (typeof v !== "string" || !DECIMAL_UINT_RE.test(v)) {
    return parseFail(field, `${field}: expected a canonical decimal-string field element, got ${JSON.stringify(v)}`);
  }
  if (BigInt(v) >= BN254_PRIME) {
    return parseFail(field, `${field}: field element >= BN254 prime`);
  }
  return v;
}

function parseProofPointPair(v: unknown, field: string): [string, string] {
  if (!Array.isArray(v) || v.length !== 2) {
    return parseFail(field, `${field}: expected an array of exactly 2 decimal strings`);
  }
  return [parseProofPoint(v[0], `${field}[0]`), parseProofPoint(v[1], `${field}[1]`)];
}

function parseProof(v: unknown): Groth16ProofDecimal {
  if (!isRecord(v)) return parseFail("proof", "proof: expected an object {a, b, c}");
  const a = parseProofPointPair(v.a, "proof.a");
  if (!Array.isArray(v.b) || v.b.length !== 2) {
    return parseFail("proof.b", "proof.b: expected an array of exactly 2 pairs");
  }
  const b: [[string, string], [string, string]] = [
    parseProofPointPair(v.b[0], "proof.b[0]"),
    parseProofPointPair(v.b[1], "proof.b[1]"),
  ];
  const c = parseProofPointPair(v.c, "proof.c");
  return { a, b, c };
}

/**
 * Parse/validate a ZK proof JSON value (already JSON-parsed). Fail-closed:
 * any missing/malformed field throws {@link ZkProofParseError}.
 */
export function parseZkProof(value: unknown): ZkProof {
  if (!isRecord(value)) return parseFail("proof", "proof JSON: expected a top-level object");
  const assetRaw = value.asset;
  if (typeof assetRaw !== "string" || !isAddress(assetRaw)) {
    parseFail("asset", `asset: expected a valid address, got ${JSON.stringify(assetRaw)}`);
  }
  return {
    policyId: parseUintField(value.policyId, "policyId"),
    asset: getAddress(assetRaw as string),
    nonce: parseUintField(value.nonce, "nonce"),
    policyCommitment: parseBytes32Field(value.policyCommitment, "policyCommitment"),
    allowlistRoot: parseBytes32Field(value.allowlistRoot, "allowlistRoot"),
    intentHash: parseBytes32Field(value.intentHash, "intentHash"),
    nullifier: parseBytes32Field(value.nullifier, "nullifier"),
    spendStateBefore: parseBytes32Field(value.spendStateBefore, "spendStateBefore"),
    spendStateAfter: parseBytes32Field(value.spendStateAfter, "spendStateAfter"),
    nowTs: parseUintField(value.nowTs, "nowTs"),
    proof: parseProof(value.proof),
  };
}

/** Parse/validate ZK proof JSON text. Throws {@link ZkProofParseError}. */
export function parseZkProofJsonText(text: string): ZkProof {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    return parseFail("proof", `proof JSON: not valid JSON (${err instanceof Error ? err.message : String(err)})`);
  }
  return parseZkProof(parsed);
}

/**
 * Locked public-signal order (spec §10/D5, 9 signals). Signal 2 is the
 * intent struct hash, taken verbatim from the proof JSON `intentHash` field.
 */
export const ZK_PUBLIC_SIGNAL_ORDER = [
  "policyCommitment",
  "allowlistRoot",
  "intentHashStruct",
  "nullifier",
  "spendStateBefore",
  "spendStateAfter",
  "nowTs",
  "asset",
  "nonce",
] as const;

export type ZkPublicSignalName = (typeof ZK_PUBLIC_SIGNAL_ORDER)[number];

/** Assemble the 9 public signals (as field elements) in the locked order. */
export function assembleZkPublicSignals(
  proof: ZkProof,
): [bigint, bigint, bigint, bigint, bigint, bigint, bigint, bigint, bigint] {
  return [
    BigInt(proof.policyCommitment), // 0 policyCommitment
    BigInt(proof.allowlistRoot), //    1 allowlistRoot
    BigInt(proof.intentHash), //       2 intentHashStruct (JSON `intentHash`)
    BigInt(proof.nullifier), //        3 nullifier
    BigInt(proof.spendStateBefore), // 4 spendStateBefore
    BigInt(proof.spendStateAfter), //  5 spendStateAfter
    BigInt(proof.nowTs), //            6 nowTs (execution-time signal, D6)
    BigInt(proof.asset), //            7 asset
    BigInt(proof.nonce), //            8 nonce
  ];
}
