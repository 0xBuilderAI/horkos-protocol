/**
 * policy.ts — Dashboard v2 data helpers: portfolio lookups, module reads,
 * human-readable receipt actions, explorer links, activity aggregation.
 * Local ABIs only (mirrors contracts); no SDK imports, per dashboard policy.
 */
import type { Address } from "viem";
import type { ComplianceReceiptV2, PolicyView, ReceiptExportEntry } from "./types";

export const portfolioReadAbi = [
  {
    type: "function", name: "getPolicyIdsByOwner", stateMutability: "view",
    inputs: [{ name: "owner", type: "address" }],
    outputs: [{ name: "", type: "uint256[]" }],
  },
  {
    type: "function", name: "getPolicyIdsByAgent", stateMutability: "view",
    inputs: [{ name: "agent", type: "address" }],
    outputs: [{ name: "", type: "uint256[]" }],
  },
] as const;

export const moduleReadAbi = [
  {
    type: "function", name: "getTokenSpendPolicy", stateMutability: "view",
    inputs: [{ name: "policyId", type: "uint256" }],
    outputs: [{
      name: "", type: "tuple",
      components: [
        { name: "token", type: "address" },
        { name: "decimals", type: "uint8" },
        { name: "maxSpendPerTx", type: "uint256" },
        { name: "maxSpendPerDay", type: "uint256" },
        { name: "windowStart", type: "uint256" },
        { name: "spentInWindow", type: "uint256" },
        { name: "configured", type: "bool" },
      ],
    }],
  },
  {
    type: "function", name: "getSwapPolicy", stateMutability: "view",
    inputs: [{ name: "policyId", type: "uint256" }],
    outputs: [{
      name: "", type: "tuple",
      components: [
        { name: "router", type: "address" },
        { name: "tokenIn", type: "address" },
        { name: "weth", type: "address" },
        { name: "maxInPerTx", type: "uint256" },
        { name: "maxInPerDay", type: "uint256" },
        { name: "outputAllowlistEnabled", type: "bool" },
        { name: "windowStart", type: "uint256" },
        { name: "spentInWindow", type: "uint256" },
        { name: "configured", type: "bool" },
      ],
    }],
  },
  {
    type: "function", name: "spentInCurrentWindow", stateMutability: "view",
    inputs: [{ name: "policyId", type: "uint256" }],
    outputs: [{ name: "", type: "uint256" }],
  },
] as const;

export interface ModuleCard {
  address: Address;
  kind: "erc20" | "swap" | "unknown";
  title: string;
  rows: [string, string][];
}

const ZERO = "0x0000000000000000000000000000000000000000";
const SWAP_SELECTORS = new Set(["0x38ed1739", "0x5c11d795", "0x7ff36ab5", "0x18cbafe5"]);

function shortAddr(a: string): string {
  return a.length > 12 ? `${a.slice(0, 6)}…${a.slice(-4)}` : a;
}

/** Human-readable action derived from the receipt's own fields (no calldata in the schema). */
export function humanAction(r: ComplianceReceiptV2): string {
  const hasToken = r.tokenIn !== ZERO || r.tokenAmount !== "0" || r.tokenOut !== ZERO;
  const sel = r.functionSelector.toLowerCase();
  if (hasToken) {
    if (SWAP_SELECTORS.has(sel)) return `Swap ${r.tokenAmount} of ${shortAddr(r.tokenIn)} → ${shortAddr(r.tokenOut)}`;
    if (sel === "0xa9059cbb") return `Transfer ${r.tokenAmount} of ${shortAddr(r.tokenIn)} to ${shortAddr(r.tokenOut)}`;
    if (sel === "0x23b872dd") return `TransferFrom ${r.tokenAmount} of ${shortAddr(r.tokenIn)} to ${shortAddr(r.tokenOut)}`;
    return `Token call ${r.tokenAmount} of ${shortAddr(r.tokenIn)} → ${shortAddr(r.tokenOut)}`;
  }
  if (BigInt(r.valueWei) > 0n) return `Send ${r.valueWei} wei to ${shortAddr(r.targetContract)}`;
  return `Call ${shortAddr(r.targetContract)} (${r.functionSelector})`;
}

export function explorerTxUrl(chainId: number, hash: string): string | null {
  if (chainId === 84532) return `https://sepolia.basescan.org/tx/${hash}`;
  if (chainId === 8453) return `https://basescan.org/tx/${hash}`;
  if (chainId === 1) return `https://etherscan.io/tx/${hash}`;
  return null;
}

export function explorerAddressUrl(chainId: number, addr: string): string | null {
  if (chainId === 84532) return `https://sepolia.basescan.org/address/${addr}`;
  if (chainId === 8453) return `https://basescan.org/address/${addr}`;
  if (chainId === 1) return `https://etherscan.io/address/${addr}`;
  return null;
}

export interface ActivityDay {
  day: string; // YYYY-MM-DD (UTC)
  count: number;
  totalValueWei: bigint;
}

export function activityByDay(entries: ReceiptExportEntry[]): ActivityDay[] {
  const byDay = new Map<string, ActivityDay>();
  for (const e of entries) {
    if (e.status === "orphaned") continue;
    const day = new Date(e.receipt.timestamp * 1000).toISOString().slice(0, 10);
    const cur = byDay.get(day) ?? { day, count: 0, totalValueWei: 0n };
    cur.count += 1;
    try { cur.totalValueWei += BigInt(e.receipt.valueWei); } catch { /* keep count only */ }
    byDay.set(day, cur);
  }
  return [...byDay.values()].sort((a, b) => a.day.localeCompare(b.day)).slice(-31);
}

export interface MerkleStep {
  level: number;
  side: "left" | "right"; // where the sibling sits
  sibling: string;
}

/** Proof steps for display: at each level, which side the sibling hash goes on. */
export function merkleSteps(entry: ReceiptExportEntry): MerkleStep[] {
  if (entry.leafIndex == null) return [];
  return entry.proof.map((sibling, level) => ({
    level,
    side: (entry.leafIndex! >> level) & 1 ? "left" : "right",
    sibling,
  }));
}

export function chainName(chainId: number): string {
  switch (chainId) {
    case 84532: return "Base Sepolia";
    case 8453: return "Base";
    case 1: return "Ethereum";
    case 31337: return "Anvil (local)";
    default: return `Chain ${chainId}`;
  }
}

// --- Fleet helpers (Phase 5) ---
export const FLEET_MAX_READS = 20;
export const NEAR_CAP_PERCENT = 85;

export type PolicyStatus = "revoked" | "expired" | "active";

function canonicalPolicyId(value: string | bigint | number | null | undefined): string | null {
  if (value === null || value === undefined || value === "") return null;
  try {
    const n = BigInt(value);
    if (n < 0n) return null;
    return n.toString();
  } catch {
    return null;
  }
}

/**
 * Merge candidate policy ID lists: canonicalize (decimal strings, bigint
 * and padded forms collapse), drop invalid/empty entries, dedupe, and
 * sort ascending numerically.
 */
export function mergePolicyIds(
  ...lists: readonly (readonly (string | bigint | number | null | undefined)[])[]
): string[] {
  const seen = new Set<string>();
  for (const list of lists) {
    for (const raw of list) {
      const id = canonicalPolicyId(raw);
      if (id !== null) seen.add(id);
    }
  }
  return [...seen].sort((a, b) => {
    const ai = BigInt(a);
    const bi = BigInt(b);
    return ai < bi ? -1 : ai > bi ? 1 : 0;
  });
}

/** Distinct policy IDs referenced by a receipts export (untrusted file —
 *  used only as read candidates; every row is re-read onchain). */
export function policyIdsFromReceipts(
  entries: readonly ReceiptExportEntry[] | null | undefined,
): string[] {
  if (!entries) return [];
  return mergePolicyIds(entries.map((e) => e.receipt.policyId));
}

export interface FleetCapResult {
  ids: string[];
  total: number;
  truncated: boolean;
}

/** Cap onchain fleet reads at `max` IDs, flagging truncation. */
export function capFleetIds(ids: readonly string[], max: number = FLEET_MAX_READS): FleetCapResult {
  const cap = Math.max(0, Math.floor(max));
  return { ids: ids.slice(0, cap), total: ids.length, truncated: ids.length > cap };
}

/** Near-cap predicate: spent >= 85% of cap. A zero cap is never near-cap
 *  (no allowance to measure against); overspend counts as near-cap. */
export function isNearCap(
  spent: bigint | string | number,
  cap: bigint | string | number,
  thresholdPercent: number = NEAR_CAP_PERCENT,
): boolean {
  let s: bigint;
  let c: bigint;
  try {
    s = BigInt(spent);
    c = BigInt(cap);
  } catch {
    return false;
  }
  if (c <= 0n) return false;
  return s * 100n >= c * BigInt(Math.floor(thresholdPercent));
}

/** Whole-percent of cap spent, or null when cap is zero/unparseable. */
export function allowancePercent(
  spent: bigint | string | number,
  cap: bigint | string | number,
): number | null {
  try {
    const s = BigInt(spent);
    const c = BigInt(cap);
    if (c <= 0n) return null;
    return Number((s * 100n) / c);
  } catch {
    return null;
  }
}

export function policyStatus(
  policy: Pick<PolicyView, "revoked" | "expiryTimestamp">,
  nowSeconds: number = Math.floor(Date.now() / 1000),
): PolicyStatus {
  if (policy.revoked) return "revoked";
  if (policy.expiryTimestamp <= BigInt(Math.floor(nowSeconds))) return "expired";
  return "active";
}

// --- Policy creation (Phase 6 wizard) ---
export const policyRegistryWriteAbi = [
  {
    type: "function",
    name: "createPolicy",
    stateMutability: "nonpayable",
    inputs: [
      { name: "agent", type: "address" },
      { name: "maxSpendPerTx", type: "uint256" },
      { name: "maxSpendPerDay", type: "uint256" },
      { name: "allowedTargets", type: "address[]" },
      { name: "expiryTimestamp", type: "uint256" },
    ],
    outputs: [{ name: "policyId", type: "uint256" }],
  },
  {
    type: "function",
    name: "deposit",
    stateMutability: "payable",
    inputs: [{ name: "policyId", type: "uint256" }],
    outputs: [],
  },
  {
    type: "function",
    name: "policyCount",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "uint256" }],
  },
  {
    type: "event",
    name: "PolicyCreated",
    inputs: [
      { name: "policyId", type: "uint256", indexed: true },
      { name: "owner", type: "address", indexed: true },
      { name: "agent", type: "address", indexed: true },
      { name: "maxSpendPerTx", type: "uint256", indexed: false },
      { name: "maxSpendPerDay", type: "uint256", indexed: false },
      { name: "expiryTimestamp", type: "uint256", indexed: false },
    ],
  },
] as const;

/** Contract cap: at most 32 allowed targets per policy. */
export const MAX_TARGETS_PER_POLICY = 32;

/**
 * Latest policy IDs, descending, from a registry `policyCount`.
 * Policy IDs start at 1 (id 0 means "none"), so the newest policy is
 * `count` itself. Pure — used by the network-home latest row and tests.
 */
export function latestPolicyIds(count: bigint | number, limit = 10): bigint[] {
  const total = typeof count === "bigint" ? count : BigInt(Math.trunc(count));
  if (total <= 0n || limit <= 0) return [];
  const n = total < BigInt(limit) ? total : BigInt(limit);
  const out: bigint[] = [];
  for (let i = 0n; i < n; i++) out.push(total - i);
  return out;
}

/** Expiry unix timestamp (seconds) `days` from `nowSeconds`. */
export function expiryTimestampFromDays(days: number, nowSeconds: number): bigint {
  return BigInt(nowSeconds) + BigInt(days) * 86400n;
}

export type PolicyTarget = Address;
