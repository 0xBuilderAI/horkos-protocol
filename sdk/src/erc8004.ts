/**
 * erc8004.ts — Horkos Phase 3 ERC-8004 interop (evidence pointer only).
 *
 * The ERC-8004 validation registry is still evolving, so this module is
 * deliberately isolated and minimal: an anchored Merkle root becomes the
 * `requestHash` of a `validationRequest`. The root IS the evidence: anyone
 * can recompute it from receipts and verify inclusion against the batch
 * anchored in ComplianceAnchor. If the registry ABI drifts, only this file
 * changes — the evidence pointer (the root) survives the drift.
 *
 * Horkos does not mint ERC-8004 identities: the caller supplies an existing
 * `agentId` (ERC-721 identity) and a validator address.
 */
import {
  getAddress,
  type Account,
  type Address,
  type Chain,
  type Hex,
  type PublicClient,
  type Transport,
  type WalletClient,
} from "viem";

/**
 * Minimal validation-registry ABI.
 *
 * `getValidationStatus` is declared defensively as `(bool, uint256)` —
 * `(registered, score)` — per the Phase 3 locked interface, but the read
 * helper below tolerates other shapes (boolean, ERC-8004-draft tuples,
 * objects, or a reverting selector) instead of trusting this declaration.
 */
export const validationRegistryAbi = [
  {
    type: "function",
    name: "validationRequest",
    stateMutability: "nonpayable",
    inputs: [
      { name: "agentId", type: "uint256" },
      { name: "validatorAddress", type: "address" },
      { name: "requestURI", type: "string" },
      { name: "requestHash", type: "bytes32" },
    ],
    outputs: [],
  },
  {
    type: "function",
    name: "getValidationStatus",
    stateMutability: "view",
    inputs: [
      { name: "agentId", type: "uint256" },
      { name: "validatorAddress", type: "address" },
    ],
    outputs: [
      { name: "registered", type: "bool" },
      { name: "score", type: "uint256" },
    ],
  },
] as const;

export interface ValidationEvidence {
  agentId: bigint;
  validatorAddress: Address;
  requestURI: string;
  /** The anchored batch Merkle root — the evidence pointer. */
  requestHash: Hex;
}

/**
 * Build submittable validation evidence for an anchored batch.
 * `requestHash` is the tree root; the default URI is `horkos://batch/<root>`
 * (override with an IPFS/HTTPS metadata URI in production).
 */
export function buildValidationEvidence(params: {
  tree: { root: Hex };
  agentId: bigint | number | string;
  validatorAddress: Address;
  requestURI?: string;
}): ValidationEvidence {
  const requestHash = params.tree.root;
  return {
    agentId: BigInt(params.agentId),
    validatorAddress: getAddress(params.validatorAddress),
    requestURI: params.requestURI ?? `horkos://batch/${requestHash}`,
    requestHash,
  };
}

/** Submit one validation request against the registry. Returns the tx hash. */
export async function submitValidationRequest(params: {
  walletClient: WalletClient<Transport, Chain, Account>;
  validationRegistry: Address;
  evidence: ValidationEvidence;
}): Promise<Hex> {
  return params.walletClient.writeContract({
    account: params.walletClient.account,
    chain: params.walletClient.chain,
    address: params.validationRegistry,
    abi: validationRegistryAbi,
    functionName: "validationRequest",
    args: [
      params.evidence.agentId,
      params.evidence.validatorAddress,
      params.evidence.requestURI,
      params.evidence.requestHash,
    ],
  });
}

function toScore(v: unknown): number | null {
  if (typeof v === "bigint") return Number(v);
  if (typeof v === "number" && Number.isFinite(v)) return v;
  if (typeof v === "string" && /^-?\d+$/.test(v)) return Number(v);
  return null;
}

/**
 * Defensively decode a validation-status response of unknown shape:
 *  - `boolean`                         → registered, no score
 *  - `[bool, score]`                   → our declared shape
 *  - `[response, hash, tag1, tag2, lastUpdate]` (ERC-8004 draft tuple)
 *                                      → registered iff lastUpdate > 0,
 *                                        score = response (0–100 scale)
 *  - `{registered, score}` object      → passed through (score coerced)
 * Anything else → `{registered:false, score:null}`.
 */
function parseValidationStatus(raw: unknown): { registered: boolean; score: number | null } {
  if (typeof raw === "boolean") return { registered: raw, score: null };
  if (Array.isArray(raw)) {
    if (typeof raw[0] === "boolean") {
      return { registered: raw[0], score: raw.length > 1 ? toScore(raw[1]) : null };
    }
    if (typeof raw[0] === "bigint" || typeof raw[0] === "number") {
      const response = toScore(raw[0]);
      const lastUpdate = raw.length > 4 ? toScore(raw[4]) : null;
      return {
        registered: lastUpdate !== null ? lastUpdate > 0 : response !== null,
        score: response !== null && response >= 0 && response <= 100 ? response : null,
      };
    }
    return { registered: false, score: null };
  }
  if (raw && typeof raw === "object") {
    const o = raw as { registered?: unknown; score?: unknown; response?: unknown };
    if (typeof o.registered === "boolean") {
      return { registered: o.registered, score: toScore(o.score) };
    }
    if (o.response !== undefined) {
      const response = toScore(o.response);
      return { registered: response !== null, score: response };
    }
  }
  return { registered: false, score: null };
}

/**
 * Read validation status for (agentId, validator). Tolerates spec drift:
 * an unexpected return shape — or a reverting selector on a registry that
 * renamed the function — reads as `{registered:false, score:null}` rather
 * than throwing into dashboard/pipeline code.
 */
export async function getValidationStatus(params: {
  publicClient: PublicClient;
  validationRegistry: Address;
  agentId: bigint | number | string;
  validatorAddress: Address;
}): Promise<{ registered: boolean; score: number | null }> {
  try {
    const raw: unknown = await params.publicClient.readContract({
      address: params.validationRegistry,
      abi: validationRegistryAbi,
      functionName: "getValidationStatus",
      args: [BigInt(params.agentId), getAddress(params.validatorAddress)],
    });
    return parseValidationStatus(raw);
  } catch {
    return { registered: false, score: null };
  }
}
