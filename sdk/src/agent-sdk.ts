/**
 * agent-sdk.ts — Horkos Phase 1 agent-side signing SDK (Viem).
 *
 * SECURITY MODEL
 * The agent holds ONLY a scoped session key (here: a local Viem private key
 * for the MVP; in production: a KMS/TEE-held key with a short TTL). It never
 * signs a raw transaction and never holds the owner's master key or funds.
 * It signs an EIP-712 *Intent*: a typed, policyId-bound statement of
 * "call this target, with this exact calldata, spending at most this much,
 * before this deadline, exactly once (nonce)". The PolicyRegistry contract
 * re-derives the same hash on-chain and only executes if every policy rule
 * still holds at execution time — so a fully compromised agent is bounded
 * by the policy, and a tampered intent fails signature recovery.
 */
import {
  encodeFunctionData,
  hashTypedData,
  isAddress,
  keccak256,
  parseUnits,
  toFunctionSelector,
  type Address,
  type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";

// ---------------------------------------------------------------------------
// Types — field order/names MUST match PolicyRegistry.Intent + INTENT_TYPEHASH
// ("Intent(uint256 policyId,address targetContract,bytes4 functionSelector,
//   bytes32 calldataHash,uint256 value,uint256 timestamp,uint256 nonce)")
// ---------------------------------------------------------------------------

export interface Intent {
  policyId: bigint;
  targetContract: Address;
  functionSelector: Hex; // bytes4, e.g. "0xa9059cbb"
  calldataPayload: Hex;
  value: bigint; // native wei (smallest unit) — never a float
  timestamp: bigint; // deadline, unix seconds
  nonce: bigint;
}

export interface SignedIntent {
  intent: Intent;
  signature: Hex;
  /** Address recovered from the signature == the policy's `agent`. */
  signer: Address;
  chainId: number;
  verifyingContract: Address;
}

/** EIP-712 domain. `chainId` + `verifyingContract` stop cross-chain and
 *  cross-deployment replay of a captured signature. */
export function getHorkosDomain(chainId: number, verifyingContract: Address) {
  return {
    name: "Horkos PolicyRegistry",
    version: "1",
    chainId,
    verifyingContract,
  } as const;
}

/**
 * EIP-712 message shape. Note `calldataHash` (bytes32), NOT the raw calldata:
 * the contract hashes `keccak256(calldataPayload)` the same way, so signing
 * the hash keeps the typed-data encoding fixed-size regardless of payload.
 */
export const INTENT_TYPES = {
  Intent: [
    { name: "policyId", type: "uint256" },
    { name: "targetContract", type: "address" },
    { name: "functionSelector", type: "bytes4" },
    { name: "calldataHash", type: "bytes32" },
    { name: "value", type: "uint256" },
    { name: "timestamp", type: "uint256" },
    { name: "nonce", type: "uint256" },
  ],
} as const;

function toEip712Message(intent: Intent) {
  return {
    policyId: intent.policyId,
    targetContract: intent.targetContract,
    functionSelector: intent.functionSelector,
    calldataHash: keccak256(intent.calldataPayload),
    value: intent.value,
    timestamp: intent.timestamp,
    nonce: intent.nonce,
  };
}

/** The exact digest the contract recomputes in `getIntentHash`. */
export function hashIntent(intent: Intent, chainId: number, verifyingContract: Address): Hex {
  return hashTypedData({
    domain: getHorkosDomain(chainId, verifyingContract),
    types: INTENT_TYPES,
    primaryType: "Intent",
    message: toEip712Message(intent),
  });
}

// ---------------------------------------------------------------------------
// Dangerous selectors (mirrors PolicyRegistry). The SDK refuses to even
// build such intents by default: `approve` with value=0 bypasses every
// spend limit by granting persistent allowance. An owner who truly needs
// one enables a selector allowlist on-chain first, then passes
// `allowDangerousSelector: true` knowingly.
// ---------------------------------------------------------------------------
export const DANGEROUS_SELECTORS = new Set([
  "0x095ea7b3", // approve(address,uint256)
  "0xa22cb465", // setApprovalForAll(address,bool)
  "0x39509351", // increaseAllowance(address,uint256)
  "0xa457c2d7", // decreaseAllowance(address,uint256)
]);

export function isDangerousSelector(selector: Hex): boolean {
  return DANGEROUS_SELECTORS.has(selector.toLowerCase() as Hex);
}

// ---------------------------------------------------------------------------
// Amounts: decimals-safe conversion
// ---------------------------------------------------------------------------

/**
 * Convert a HUMAN amount string to the smallest unit, exactly.
 * - Accepts `string` only. A JS `number` here is a bug (0.1 + 0.2 !== 0.3 in
 *   floats) and is rejected at the type level and at runtime for JS callers.
 * - Rejects more fraction digits than `decimals` instead of silently
 *   truncating — silent truncation is how "0.0000001 USDC" becomes a
 *   limit bypass or a stuck intent.
 * Example: toSmallestUnit("1.5", 6) === 1500000n  (1.5 USDC)
 *          toSmallestUnit("0.25", 18) === 250000000000000000n (0.25 ETH)
 */
export function toSmallestUnit(amount: string, decimals: number): bigint {
  if (typeof amount !== "string") {
    throw new TypeError(`amount must be a string (got ${typeof amount}); floats lose precision`);
  }
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 255) {
    throw new RangeError(`decimals must be an integer in [0, 255] (got ${decimals})`);
  }
  if (!/^\d+(\.\d+)?$/.test(amount)) {
    throw new SyntaxError(`amount must be a non-negative decimal string (got "${amount}")`);
  }
  const fraction = amount.split(".")[1] ?? "";
  if (fraction.length > decimals) {
    throw new RangeError(
      `amount "${amount}" has ${fraction.length} fraction digits but token has only ${decimals} decimals; refusing to truncate`,
    );
  }
  return parseUnits(amount, decimals);
}

// ---------------------------------------------------------------------------
// Helpers agents actually need
// ---------------------------------------------------------------------------

/** Selector for a human signature like "transfer(address,uint256)". */
export function functionSelectorFor(humanSignature: string): Hex {
  return toFunctionSelector(humanSignature);
}

/** Encode a call against any ABI — the agent never hand-assembles calldata. */
export function encodeCall(params: {
  abi: readonly unknown[];
  functionName: string;
  args?: readonly unknown[];
}): Hex {
  // viem types this narrowly; callers pass a concrete `as const` ABI.
  return encodeFunctionData(params as never);
}

/** First 4 bytes of calldata, or the zero selector for a plain transfer. */
export function selectorOfCalldata(calldata: Hex): Hex {
  if (calldata === "0x") return "0x00000000";
  if (calldata.length < 10) throw new SyntaxError("calldata shorter than a 4-byte selector");
  return calldata.slice(0, 10).toLowerCase() as Hex;
}

function randomNonce(): bigint {
  // 128 bits of entropy. Unordered nonces (contract tracks used ones) let
  // parallel agent workers sign concurrently without a shared counter or
  // a race to claim the next sequential nonce.
  const buf = new Uint8Array(16);
  globalThis.crypto.getRandomValues(buf);
  const hex = Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
  const n = BigInt(`0x${hex}`);
  return n === 0n ? 1n : n;
}

/** Fail fast on intents that could never pass on-chain — cheaper than a revert. */
export function assertIntentSane(intent: Intent, opts?: { nowSeconds?: bigint }): void {
  const now = opts?.nowSeconds ?? BigInt(Math.floor(Date.now() / 1000));
  if (!isAddress(intent.targetContract)) throw new TypeError(`invalid targetContract: ${intent.targetContract}`);
  if (intent.targetContract === "0x0000000000000000000000000000000000000000") {
    throw new TypeError("targetContract must not be the zero address");
  }
  if (intent.policyId <= 0n) throw new RangeError("policyId must be > 0");
  if (intent.value < 0n) throw new RangeError("value must be >= 0");
  if (intent.timestamp <= now) throw new RangeError(`intent deadline ${intent.timestamp} is already past (now=${now})`);
  const actual = selectorOfCalldata(intent.calldataPayload);
  if (actual !== intent.functionSelector.toLowerCase()) {
    throw new SyntaxError(
      `functionSelector ${intent.functionSelector} != selector in calldata ${actual}; signed and executed calls would differ`,
    );
  }
}

// ---------------------------------------------------------------------------
// Core API
// ---------------------------------------------------------------------------

export interface CreateSignedIntentParams {
  /** Scoped session key (MVP: local key; prod: KMS/TEE). NEVER the owner key. */
  sessionPrivateKey: Hex;
  chainId: number;
  verifyingContract: Address;
  policyId: bigint;
  targetContract: Address;
  /** Exact calldata to execute. Selector is derived from it unless given. */
  calldata: Hex;
  functionSelector?: Hex;
  /** Native wei to attach (smallest unit). Use toSmallestUnit for tokens. */
  value?: bigint;
  /** Explicit nonce (tests/deterministic flows). Random 128-bit by default. */
  nonce?: bigint;
  /** Deadline as unix seconds. Default: now + 5 minutes. Short is safer:
   *  a leaked signed intent is only usable inside its window. */
  deadline?: bigint;
  ttlSeconds?: number;
  /** Developer opt-in for approve-like calls (requires on-chain allowlist). */
  allowDangerousSelector?: boolean;
}

/**
 * Build + EIP-712-sign an Intent. Returns the full JSON payload a verifier
 * or relayer needs — the agent itself never sends a transaction.
 */
export async function createSignedIntent(params: CreateSignedIntentParams): Promise<SignedIntent> {
  const account = privateKeyToAccount(params.sessionPrivateKey);
  const value = params.value ?? 0n;
  const now = BigInt(Math.floor(Date.now() / 1000));
  const timestamp = params.deadline ?? now + BigInt(params.ttlSeconds ?? 300);
  const functionSelector = params.functionSelector ?? selectorOfCalldata(params.calldata);

  const intent: Intent = {
    policyId: params.policyId,
    targetContract: params.targetContract,
    functionSelector: functionSelector.toLowerCase() as Hex,
    calldataPayload: params.calldata,
    value,
    timestamp,
    nonce: params.nonce ?? randomNonce(),
  };

  assertIntentSane(intent);
  if (isDangerousSelector(intent.functionSelector) && params.allowDangerousSelector !== true) {
    throw new SyntaxError(
      `refusing to sign dangerous selector ${intent.functionSelector} (approve-like): ` +
        `it grants persistent allowance bypassing spend limits. If the policy owner ` +
        `has enabled a selector allowlist on-chain, pass allowDangerousSelector: true.`,
    );
  }

  const signature = await account.signTypedData({
    domain: getHorkosDomain(params.chainId, params.verifyingContract),
    types: INTENT_TYPES,
    primaryType: "Intent",
    message: toEip712Message(intent),
  });

  return {
    intent,
    signature,
    signer: account.address,
    chainId: params.chainId,
    verifyingContract: params.verifyingContract,
  };
}
