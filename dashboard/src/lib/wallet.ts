/**
 * wallet.ts — injected-wallet connection + pure policy-draft validation
 * for the Phase-6 creation wizard.
 *
 * Locked interfaces (plan Task 1):
 *  - getInjectedProvider(): EIP1193 | undefined
 *  - connectInjectedWallet(): Promise<{address, chainId}>
 *  - chainForRpc(rpc) → anvil for local RPCs, else Base Sepolia
 *  - parseCapEther(input): bigint        (throws on invalid/negative)
 *  - validatePolicyDraft(draft)          (throws field-named errors)
 *
 * The validators are pure (no window/DOM access) so test-verify can run
 * them under tsx/Node. Nothing here ever sends a transaction — the wizard
 * validates first, then writes with a viem wallet client.
 */
import {
  getAddress,
  isAddress,
  parseEther,
  type Address,
  type EIP1193Provider,
} from "viem";
import { anvil, baseSepolia, type Chain } from "viem/chains";
import { MAX_TARGETS_PER_POLICY } from "./policy";

const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

/** The injected (EIP-1193) provider, if the page runs in a wallet browser. */
export function getInjectedProvider(): EIP1193Provider | undefined {
  if (typeof window === "undefined") return undefined;
  const w = window as unknown as { ethereum?: EIP1193Provider };
  return w.ethereum;
}

/**
 * Connect the injected wallet: eth_requestAccounts + eth_chainId.
 * Throws a plain Error with a clear hint when no wallet is present —
 * callers must catch and surface it, never crash.
 */
export async function connectInjectedWallet(): Promise<{ address: Address; chainId: number }> {
  const provider = getInjectedProvider();
  if (!provider) {
    throw new Error(
      "No injected wallet found. Install a wallet extension (e.g. MetaMask) or open this page in a wallet browser, then try again.",
    );
  }
  let accounts: unknown;
  try {
    accounts = await provider.request({ method: "eth_requestAccounts" });
  } catch (err) {
    throw new Error(shortErrorMessage(err, "Wallet connection was rejected."));
  }
  const list = Array.isArray(accounts) ? accounts : [];
  const first = list[0];
  if (typeof first !== "string" || !isAddress(first)) {
    throw new Error("Wallet returned no usable account address.");
  }
  let chainId = 0;
  try {
    const raw = await provider.request({ method: "eth_chainId" });
    chainId = typeof raw === "string" ? Number.parseInt(raw, 16) : Number(raw);
    if (!Number.isFinite(chainId)) chainId = 0;
  } catch {
    chainId = 0; // address is connected; chainId is informational only
  }
  return { address: getAddress(first), chainId };
}

/** First line of an error message, capped — for surfacing tx/wallet errors. */
export function shortErrorMessage(err: unknown, fallback = "Transaction failed."): string {
  const msg = err instanceof Error ? err.message : String(err ?? "");
  const first = msg.split("\n").map((s) => s.trim()).find(Boolean) ?? "";
  if (!first) return fallback;
  return first.length > 300 ? `${first.slice(0, 300)}…` : first;
}

/**
 * Chain for a configured RPC URL: a local Anvil RPC targets the `anvil`
 * chain definition, everything else is Base Sepolia (the deploy target).
 */
export function chainForRpc(rpc: string | null | undefined): Chain {
  const r = (rpc ?? "").toLowerCase();
  if (r.includes("127.0.0.1") || r.includes("localhost")) return anvil;
  return baseSepolia;
}

/**
 * Parse a user-entered ETH cap to wei. Throws on empty/garbage/negative
 * input; zero parses to 0n here and is rejected by validatePolicyDraft
 * (a zero cap would revert onchain with InvalidLimits).
 */
export function parseCapEther(input: string): bigint {
  const text = typeof input === "string" ? input.trim() : "";
  if (!text) throw new Error("cap: amount is empty");
  if (text.startsWith("-")) throw new Error(`cap: amount must not be negative ("${text}")`);
  let value: bigint;
  try {
    value = parseEther(text);
  } catch {
    throw new Error(`cap: invalid ETH amount "${text}"`);
  }
  if (value < 0n) throw new Error(`cap: amount must not be negative ("${text}")`);
  return value;
}

export interface PolicyDraftInput {
  agent: string;
  perTxEther: string;
  perDayEther: string;
  targetsText: string;
  expiryDays: number | string;
}

export interface ValidatedPolicyDraft {
  agent: Address;
  maxPerTx: bigint;
  maxPerDay: bigint;
  targets: Address[];
  expiryDays: number;
}

function parseCapField(field: "perTxEther" | "perDayEther", input: string): bigint {
  try {
    return parseCapEther(input);
  } catch (err) {
    const reason = err instanceof Error ? err.message.replace(/^cap:\s*/, "") : "invalid amount";
    throw new Error(`${field}: ${reason}`);
  }
}

/**
 * Validate a wizard draft *before* any wallet prompt / transaction.
 * Throws field-named errors (`agent: …`, `perDayEther: …`, `targets: …`,
 * `expiryDays: …`) mirroring the contract's createPolicy rules:
 * non-zero agent, positive caps with perDay ≥ perTx, ≥1 unique valid
 * non-zero target (max 32), expiryDays an integer in 1..3650.
 */
export function validatePolicyDraft(draft: PolicyDraftInput): ValidatedPolicyDraft {
  const agentText = typeof draft.agent === "string" ? draft.agent.trim() : "";
  if (!isAddress(agentText)) throw new Error(`agent: invalid address "${agentText || "(empty)"}"`);
  if (agentText.toLowerCase() === ZERO_ADDRESS) throw new Error("agent: zero address is not allowed");
  const agent = getAddress(agentText);

  const maxPerTx = parseCapField("perTxEther", draft.perTxEther);
  if (maxPerTx === 0n) throw new Error("perTxEther: cap must be greater than 0");
  const maxPerDay = parseCapField("perDayEther", draft.perDayEther);
  if (maxPerDay === 0n) throw new Error("perDayEther: cap must be greater than 0");
  if (maxPerDay < maxPerTx) {
    throw new Error("perDayEther: per-day cap must be >= per-tx cap (the contract rejects a daily cap below the per-tx cap)");
  }

  const rawTargets =
    typeof draft.targetsText === "string" ? draft.targetsText.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean) : [];
  if (rawTargets.length === 0) throw new Error("targets: at least one allowed target address is required");
  const seen = new Set<string>();
  const targets: Address[] = [];
  for (const t of rawTargets) {
    if (!isAddress(t)) throw new Error(`targets: invalid address "${t}"`);
    if (t.toLowerCase() === ZERO_ADDRESS) throw new Error(`targets: zero address "${t}" is not an allowed target`);
    const checksummed = getAddress(t);
    const key = checksummed.toLowerCase();
    if (seen.has(key)) continue; // duplicate targets are deduped
    seen.add(key);
    targets.push(checksummed);
  }
  if (targets.length === 0) throw new Error("targets: at least one allowed target address is required");
  if (targets.length > MAX_TARGETS_PER_POLICY) {
    throw new Error(`targets: at most ${MAX_TARGETS_PER_POLICY} targets per policy (got ${targets.length})`);
  }

  const expiryText = typeof draft.expiryDays === "string" ? draft.expiryDays.trim() : draft.expiryDays;
  const expiryDays = typeof expiryText === "number" ? expiryText : Number(expiryText);
  if (!Number.isInteger(expiryDays) || expiryDays < 1 || expiryDays > 3650) {
    throw new Error(`expiryDays: must be an integer between 1 and 3650 (got "${draft.expiryDays}")`);
  }

  return { agent, maxPerTx, maxPerDay, targets, expiryDays };
}
