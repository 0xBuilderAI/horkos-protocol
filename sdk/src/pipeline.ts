/**
 * pipeline.ts — Horkos Phase 3 automatic receipt pipeline.
 *
 *   IntentExecuted logs ──► IntentIndexer ──► ReceiptJournal (JSONL)
 *        ──► AnchorScheduler ──► ComplianceAnchor (or manual bundle)
 *        ──► receipts-export.json (per-receipt inclusion proofs)
 *
 * Crash/reorg semantics (spec D3):
 *  - Journaling is exactly-once per executedTxHash (append dedups).
 *  - The scheduler persists `{status:"anchoring", batchRoot, leafIndex,
 *    proof}` for every entry BEFORE broadcasting the anchor tx. If the
 *    process dies after the tx mines, `reconcile()` finds the onchain
 *    `BatchAnchored` event by root and marks entries anchored — anchoring
 *    is at-least-once (a duplicate root batch is harmless evidence),
 *    journaling never double-counts.
 *  - Entries only enter `pending` after the confirmation threshold; if a
 *    journaled tx later proves reorged-out (receipt null) reconciliation
 *    marks it `orphaned`, excluded from all future batches and scores.
 *  - Manual (no-wallet) mode writes each bundle ONCE to
 *    `bundles/<root>.json`; an operator submits it themselves and calls
 *    `markAnchoredManual(root, batchIndex)`.
 *  - After anchored transitions the exporter atomically rewrites
 *    `receipts-export.json` (spec D4) so the dashboard never needs a
 *    backend and never has to trust the file — it recomputes proofs.
 */
import { appendFile, mkdir, readFile, rename, unlink, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import {
  decodeEventLog,
  decodeFunctionData,
  getAddress,
  parseAbiItem,
  type Account,
  type Address,
  type Chain,
  type Hex,
  type PublicClient,
  type Transport,
  type WalletClient,
} from "viem";
import { complianceAnchorAbi, policyRegistryAbi } from "./abi";
import {
  anchorBatch,
  ComplianceMerkleTree,
  decodeSwapCalldata,
  type ComplianceReceipt,
} from "./receipts";

// Event fragments for viem's typed getLogs (which takes parsed event items).
// Strings mirror contracts/src/PolicyRegistry.sol + ComplianceAnchor.sol.
const intentExecutedEvent = parseAbiItem(
  "event IntentExecuted(uint256 indexed policyId, address indexed owner, address indexed agent, address target, bytes4 selector, uint256 value, uint256 nonce, bytes32 intentHash)",
);
const batchAnchoredEvent = parseAbiItem(
  "event BatchAnchored(uint256 indexed batchIndex, bytes32 indexed root, uint256 receiptCount, uint256 firstReceiptIndex, address submitter)",
);

// ---------------------------------------------------------------------------
// Journal
// ---------------------------------------------------------------------------

export type JournalStatus = "pending" | "anchoring" | "anchored" | "orphaned";

export interface JournalEntry {
  receipt: ComplianceReceipt;
  status: JournalStatus;
  batchRoot?: Hex;
  batchIndex?: number;
  leafIndex?: number;
  proof?: Hex[];
  anchorTxHash?: Hex;
}

/** Locked export contract (spec D4) — the dashboard mirrors this shape. */
export interface ReceiptExport {
  version: 2;
  receipts: {
    receipt: ComplianceReceipt;
    status: JournalStatus;
    batchRoot: Hex | null;
    batchIndex: number | null;
    leafIndex: number | null;
    proof: Hex[];
  }[];
}

export interface ReceiptJournal {
  /** False = duplicate executedTxHash (idempotent, exactly-once journaling). */
  append(e: JournalEntry): Promise<boolean>;
  list(status?: JournalStatus): Promise<JournalEntry[]>;
  update(txHash: Hex, patch: Partial<Omit<JournalEntry, "receipt">>): Promise<void>;
  load(): Promise<void>;
}

const cloneEntry = (e: JournalEntry): JournalEntry => JSON.parse(JSON.stringify(e)) as JournalEntry;

/**
 * Append-only JSONL journal. Each append/update writes one full entry
 * snapshot line; `load()` replays the file keeping the last snapshot per
 * txHash (first-appearance order). Survives restarts with no dependencies.
 */
export class FileReceiptJournal implements ReceiptJournal {
  readonly filePath: string;
  private readonly entries = new Map<string, JournalEntry>();
  private loaded = false;
  private queue: Promise<unknown> = Promise.resolve();

  constructor(filePath: string) {
    this.filePath = filePath;
  }

  private exclusive<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.queue.then(fn, fn);
    this.queue = run.catch(() => undefined);
    return run;
  }

  private async ensureLoaded(): Promise<void> {
    if (this.loaded) return;
    this.loaded = true;
    let raw: string;
    try {
      raw = await readFile(this.filePath, "utf8");
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return;
      throw err;
    }
    for (const line of raw.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const entry = JSON.parse(trimmed) as JournalEntry;
      this.entries.set(entry.receipt.executedTxHash.toLowerCase(), cloneEntry(entry));
    }
  }

  private async persist(entry: JournalEntry): Promise<void> {
    await mkdir(dirname(this.filePath), { recursive: true });
    await appendFile(this.filePath, JSON.stringify(entry) + "\n", "utf8");
  }

  async load(): Promise<void> {
    return this.exclusive(() => this.ensureLoaded());
  }

  async append(e: JournalEntry): Promise<boolean> {
    return this.exclusive(async () => {
      await this.ensureLoaded();
      const key = e.receipt.executedTxHash.toLowerCase();
      if (this.entries.has(key)) return false;
      const stored = cloneEntry(e);
      await this.persist(stored);
      this.entries.set(key, stored);
      return true;
    });
  }

  async list(status?: JournalStatus): Promise<JournalEntry[]> {
    return this.exclusive(async () => {
      await this.ensureLoaded();
      const all = [...this.entries.values()].map(cloneEntry);
      return status ? all.filter((e) => e.status === status) : all;
    });
  }

  async update(txHash: Hex, patch: Partial<Omit<JournalEntry, "receipt">>): Promise<void> {
    return this.exclusive(async () => {
      await this.ensureLoaded();
      const key = txHash.toLowerCase();
      const existing = this.entries.get(key);
      if (!existing) throw new Error(`unknown executedTxHash ${txHash}: cannot update missing journal entry`);
      const updated: JournalEntry = { ...existing, ...patch, receipt: existing.receipt };
      await this.persist(updated);
      this.entries.set(key, updated);
    });
  }
}

// ---------------------------------------------------------------------------
// Exporter (spec D4)
// ---------------------------------------------------------------------------

/**
 * Atomically rewrite the dashboard export file: write a temp file in the
 * same directory, then rename over the target (rename is atomic on POSIX
 * within one filesystem, so readers never see a torn file).
 */
export async function writeReceiptExport(entries: readonly JournalEntry[], path: string): Promise<void> {
  const payload: ReceiptExport = {
    version: 2,
    receipts: entries.map((e) => ({
      receipt: e.receipt,
      status: e.status,
      batchRoot: e.batchRoot ?? null,
      batchIndex: e.batchIndex ?? null,
      leafIndex: e.leafIndex ?? null,
      proof: e.proof ?? [],
    })),
  };
  await mkdir(dirname(path), { recursive: true });
  const tmp = `${path}.tmp-${process.pid}-${Date.now()}-${Math.floor(Math.random() * 1e9)}`;
  try {
    await writeFile(tmp, JSON.stringify(payload, null, 2) + "\n", "utf8");
    await rename(tmp, path);
  } catch (err) {
    await unlink(tmp).catch(() => undefined);
    throw err;
  }
}

// ---------------------------------------------------------------------------
// Anchor scheduler
// ---------------------------------------------------------------------------

export interface AnchorSubmitterResult {
  txHash: Hex;
  root?: Hex;
  batchIndex?: number | bigint;
}

/** Injectable broadcast seam: production uses a viem wallet (below);
 *  tests/integrators can supply a fake. Called only AFTER the journal
 *  already persists anchoring+root+proofs. */
export type AnchorSubmitter = (params: {
  root: Hex;
  tree: ComplianceMerkleTree;
  receipts: ComplianceReceipt[];
  count: number;
}) => Promise<AnchorSubmitterResult>;

export type FindBatchByRoot = (
  root: Hex,
) => Promise<{ batchIndex: number | bigint; txHash?: Hex } | null>;

export interface ManualAnchorBundle {
  root: Hex;
  count: number;
  receipts: ComplianceReceipt[];
  proofs: { executedTxHash: Hex; leafIndex: number; proof: Hex[] }[];
}

export interface AnchorSchedulerOptions {
  journal: ReceiptJournal;
  publicClient?: PublicClient;
  anchorAddress?: Address;
  walletClient?: WalletClient<Transport, Chain, Account>;
  /** Batch when pending count reaches this (default 100). */
  batchSize?: number;
  /** …or when the oldest pending entry is at least this old (default 3600s). */
  maxAgeSeconds?: number;
  /** Manual-mode bundle directory; each `<root>.json` is written once. */
  bundlesDir?: string;
  /** If set, receipts-export.json is rewritten after anchored transitions. */
  exportPath?: string;
  /** Test/integration seam — takes precedence over walletClient broadcast. */
  submitter?: AnchorSubmitter;
  /** Test/integration seam for reconcile lookups; defaults to getLogs. */
  findBatchByRoot?: FindBatchByRoot;
  nowSeconds?: () => number;
  /** PolicyRegistry address for near-cap alert reads. Falls back to each
   *  receipt's `registry` when unset. */
  registryAddress?: Address;
  /** If set, after each successful anchor tick a near-cap POST is sent here
   *  for any just-anchored policy at/above the threshold (best-effort). */
  alertWebhookUrl?: string;
  /** Near-cap threshold in percent of maxSpendPerDay (default 85). */
  alertThresholdPercent?: number;
  /** Per-policy alert cooldown in ms (default 3_600_000 = 1h). */
  alertCooldownMs?: number;
}

export interface TickResult {
  root: Hex;
  count: number;
  manual: boolean;
  batchIndex?: number;
  anchorTxHash?: Hex;
}

export class AnchorScheduler {
  readonly journal: ReceiptJournal;
  private readonly publicClient: PublicClient | undefined;
  private readonly anchorAddress: Address | undefined;
  private readonly walletClient: WalletClient<Transport, Chain, Account> | undefined;
  private readonly batchSize: number;
  private readonly maxAgeSeconds: number;
  private readonly bundlesDir: string | undefined;
  private readonly exportPath: string | undefined;
  private readonly submitter: AnchorSubmitter | undefined;
  private readonly findBatchByRoot: FindBatchByRoot | undefined;
  private readonly nowSeconds: () => number;
  private readonly registryAddress: Address | undefined;
  private readonly alertWebhookUrl: string | undefined;
  private readonly alertThresholdPercent: number;
  private readonly alertCooldownMs: number;
  /** policyId → last near-cap alert attempt (ms epoch, in-memory only). */
  private readonly lastAlertAtMs = new Map<string, number>();

  constructor(opts: AnchorSchedulerOptions) {
    this.journal = opts.journal;
    this.publicClient = opts.publicClient;
    this.anchorAddress = opts.anchorAddress;
    this.walletClient = opts.walletClient;
    this.batchSize = opts.batchSize ?? 100;
    this.maxAgeSeconds = opts.maxAgeSeconds ?? 3600;
    this.bundlesDir = opts.bundlesDir;
    this.exportPath = opts.exportPath;
    this.submitter = opts.submitter;
    this.findBatchByRoot = opts.findBatchByRoot;
    this.nowSeconds = opts.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
    this.registryAddress = opts.registryAddress;
    this.alertWebhookUrl = opts.alertWebhookUrl;
    this.alertThresholdPercent = opts.alertThresholdPercent ?? 85;
    this.alertCooldownMs = opts.alertCooldownMs ?? 3_600_000;
  }

  /**
   * Near-cap webhook alerts (best-effort, Phase 6): for each unique
   * policyId among just-anchored receipts, read spent/cap from the
   * registry; at/above threshold and cooldown elapsed → POST JSON.
   * Every failure is logged to stderr only — this never throws and
   * never breaks (or rolls back) anchoring.
   */
  private async checkNearCapAlerts(receipts: readonly ComplianceReceipt[]): Promise<void> {
    if (!this.alertWebhookUrl || !this.publicClient) return;
    const url = this.alertWebhookUrl;
    const uniquePolicyIds = [...new Set(receipts.map((r) => r.policyId))];
    for (const policyId of uniquePolicyIds) {
      try {
        const nowMs = Date.now();
        const last = this.lastAlertAtMs.get(policyId);
        if (last !== undefined && nowMs - last < this.alertCooldownMs) continue;
        const pulled = receipts.find((r) => r.policyId === policyId);
        const registry = this.registryAddress ?? pulled?.registry;
        if (!registry) continue;
        const id = BigInt(policyId);
        const spent = (await this.publicClient.readContract({
          address: registry,
          abi: policyRegistryAbi,
          functionName: "spentInCurrentWindow",
          args: [id],
        })) as bigint;
        const policy = (await this.publicClient.readContract({
          address: registry,
          abi: policyRegistryAbi,
          functionName: "getPolicy",
          args: [id],
        })) as { maxSpendPerDay: bigint };
        const cap = policy.maxSpendPerDay;
        if (typeof spent !== "bigint" || typeof cap !== "bigint" || cap <= 0n) continue;
        // Basis-point math in bigint, then to a percent with 2dp.
        const percent = Number((spent * 10000n) / cap) / 100;
        if (percent < this.alertThresholdPercent) continue;
        // Record the attempt before POSTing so a failing webhook cannot
        // be retried in a tight loop on the next tick.
        this.lastAlertAtMs.set(policyId, nowMs);
        const payload = {
          event: "near_cap",
          policyId,
          spent: spent.toString(),
          cap: cap.toString(),
          percent,
          timestamp: nowMs,
        };
        const res = await fetch(url, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(payload),
        });
        if (!res.ok) {
          console.error(
            `[horkos pipeline] near-cap alert webhook for policy ${policyId} returned HTTP ${res.status}`,
          );
        }
      } catch (err) {
        console.error(
          `[horkos pipeline] near-cap alert for policy ${policyId} failed: ${
            err instanceof Error ? err.message : String(err)
          }`,
        );
      }
    }
  }

  private get manualMode(): boolean {
    return !this.submitter && !this.walletClient;
  }

  /** Rewrite receipts-export.json from the journal (no-op without exportPath). */
  async writeExport(): Promise<void> {
    if (!this.exportPath) return;
    await writeReceiptExport(await this.journal.list(), this.exportPath);
  }

  /**
   * One scheduler step: batch pending entries if count/age thresholds are
   * met. Returns what happened, or null when nothing was due.
   */
  async tick(): Promise<TickResult | null> {
    const pending = await this.journal.list("pending");
    if (pending.length === 0) return null;
    const oldest = Math.min(...pending.map((e) => e.receipt.timestamp));
    const aged = this.nowSeconds() - oldest >= this.maxAgeSeconds;
    if (pending.length < this.batchSize && !aged) return null;

    const receipts = pending.map((e) => e.receipt);
    const tree = new ComplianceMerkleTree(receipts);
    const root = tree.root;

    // Persist anchoring+root+leafIndex+proofs BEFORE any broadcast (and
    // before writing a manual bundle) — this is the D3 crash invariant.
    for (let i = 0; i < pending.length; i++) {
      await this.journal.update(receipts[i]!.executedTxHash, {
        status: "anchoring",
        batchRoot: root,
        leafIndex: i,
        proof: tree.getProof(i),
      });
    }

    if (this.manualMode) {
      if (this.bundlesDir) {
        const bundle: ManualAnchorBundle = {
          root,
          count: receipts.length,
          receipts,
          proofs: pending.map((e, i) => ({
            executedTxHash: e.receipt.executedTxHash,
            leafIndex: i,
            proof: tree.getProof(i),
          })),
        };
        await mkdir(this.bundlesDir, { recursive: true });
        try {
          // Write-once: flag "wx" refuses to overwrite an existing bundle.
          await writeFile(join(this.bundlesDir, `${root}.json`), JSON.stringify(bundle, null, 2) + "\n", {
            flag: "wx",
          });
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
        }
      }
      await this.writeExport();
      return { root, count: receipts.length, manual: true };
    }

    // Auto mode. Wallet broadcast needs somewhere to send + a reader to
    // confirm; fail fast BEFORE persisting would be ideal, but the entries
    // are already in recoverable `anchoring` state, so a misconfiguration
    // here reconciles cleanly once fixed rather than losing evidence.
    let txHash: Hex;
    let batchIndex: number | undefined;
    if (this.submitter) {
      const submitted = await this.submitter({ root, tree, receipts, count: receipts.length });
      txHash = submitted.txHash;
      if (submitted.batchIndex !== undefined) batchIndex = Number(submitted.batchIndex);
    } else {
      if (!this.walletClient || !this.anchorAddress || !this.publicClient) {
        throw new Error(
          "AnchorScheduler auto mode requires walletClient + anchorAddress + publicClient (or a submitter); " +
            "configure a wallet or run in manual mode",
        );
      }
      const anchored = await anchorBatch({ walletClient: this.walletClient, anchorAddress: this.anchorAddress, tree });
      txHash = anchored.txHash;
      const receipt = await this.publicClient.waitForTransactionReceipt({ hash: txHash });
      for (const log of receipt.logs) {
        try {
          const decoded = decodeEventLog({ abi: complianceAnchorAbi, data: log.data, topics: log.topics });
          if (
            decoded.eventName === "BatchAnchored" &&
            getAddress(log.address) === this.anchorAddress &&
            ((decoded.args as { root: Hex }).root.toLowerCase() === root.toLowerCase())
          ) {
            batchIndex = Number((decoded.args as { batchIndex: bigint }).batchIndex);
          }
        } catch {
          /* not our event — keep scanning */
        }
      }
    }

    for (const r of receipts) {
      await this.journal.update(r.executedTxHash, {
        status: "anchored",
        anchorTxHash: txHash,
        ...(batchIndex !== undefined ? { batchIndex } : {}),
      });
    }
    await this.writeExport();
    // Best-effort only: alerts must never throw or break anchoring.
    await this.checkNearCapAlerts(receipts).catch((err) => {
      console.error(
        `[horkos pipeline] near-cap alert check failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    });
    return {
      root,
      count: receipts.length,
      manual: false,
      anchorTxHash: txHash,
      ...(batchIndex !== undefined ? { batchIndex } : {}),
    };
  }

  /** Operator path for manual bundles: after submitting `<root>.json`
   *  themselves, mark every entry for that root anchored. No wallet. */
  async markAnchoredManual(root: Hex, batchIndex: number | bigint): Promise<number> {
    const target = root.toLowerCase(); // root is a bytes32, not an address
    const entries = (await this.journal.list()).filter(
      (e) => e.batchRoot && e.batchRoot.toLowerCase() === target && e.status !== "anchored",
    );
    for (const e of entries) {
      await this.journal.update(e.receipt.executedTxHash, {
        status: "anchored",
        batchIndex: Number(batchIndex),
      });
    }
    if (entries.length > 0) await this.writeExport();
    return entries.length;
  }

  /**
   * Startup/crash recovery: for each distinct root stuck in `anchoring`,
   * look the batch up onchain and mark entries anchored by root — never
   * re-broadcast (reconciliation is read-only). Returns entries marked.
   */
  async reconcile(): Promise<number> {
    const anchoring = await this.journal.list("anchoring");
    if (anchoring.length === 0) return 0;
    const byRoot = new Map<string, JournalEntry[]>();
    for (const e of anchoring) {
      if (!e.batchRoot) continue;
      const key = e.batchRoot.toLowerCase();
      byRoot.set(key, [...(byRoot.get(key) ?? []), e]);
    }
    let marked = 0;
    for (const [key, entries] of byRoot) {
      const root = entries[0]!.batchRoot!;
      const found = await this.lookupBatch(root);
      if (!found) continue;
      for (const e of entries) {
        await this.journal.update(e.receipt.executedTxHash, {
          status: "anchored",
          batchIndex: Number(found.batchIndex),
          ...(found.txHash ? { anchorTxHash: found.txHash } : {}),
        });
        marked += 1;
      }
      void key;
    }
    if (marked > 0) await this.writeExport();
    return marked;
  }

  private async lookupBatch(root: Hex): Promise<{ batchIndex: number | bigint; txHash?: Hex } | null> {
    if (this.findBatchByRoot) return this.findBatchByRoot(root);
    if (!this.publicClient || !this.anchorAddress) return null;
    const logs = await this.publicClient.getLogs({
      address: this.anchorAddress,
      event: batchAnchoredEvent,
      args: { root },
      fromBlock: 0n,
      toBlock: "latest",
    });
    const log = logs[0];
    if (!log) return null;
    const args = (log as { args?: { batchIndex?: bigint } }).args;
    if (!args || args.batchIndex === undefined) return null;
    return { batchIndex: args.batchIndex, txHash: log.transactionHash };
  }
}

// ---------------------------------------------------------------------------
// Intent indexer
// ---------------------------------------------------------------------------

export interface IntentIndexerOptions {
  publicClient: PublicClient;
  registryAddress: Address;
  journal: ReceiptJournal;
  /** Journal only after this many confirmations (default 1). */
  confirmations?: number;
}

interface IntentExecutedArgs {
  policyId: bigint;
  owner: Address;
  agent: Address;
  target: Address;
  selector: Hex;
  value: bigint;
  nonce: bigint;
  intentHash: Hex;
}

interface RawIntentLog {
  args?: IntentExecutedArgs;
  transactionHash?: Hex;
  blockNumber?: bigint | null;
}

export class IntentIndexer {
  readonly journal: ReceiptJournal;
  private readonly publicClient: PublicClient;
  private readonly registryAddress: Address;
  private readonly confirmations: number;
  private readonly blockTimestamps = new Map<bigint, number>();

  constructor(opts: IntentIndexerOptions) {
    this.publicClient = opts.publicClient;
    this.registryAddress = getAddress(opts.registryAddress);
    this.journal = opts.journal;
    this.confirmations = opts.confirmations ?? 1;
  }

  private async chainId(): Promise<number> {
    const client = this.publicClient as PublicClient & { chain?: { id: number }; getChainId?: () => Promise<number> };
    if (client.chain?.id) return client.chain.id;
    if (typeof client.getChainId === "function") return client.getChainId();
    return 0;
  }

  private async blockTimestamp(blockNumber: bigint): Promise<number> {
    const cached = this.blockTimestamps.get(blockNumber);
    if (cached !== undefined) return cached;
    const block = await this.publicClient.getBlock({ blockNumber });
    const ts = Number(block.timestamp);
    this.blockTimestamps.set(blockNumber, ts);
    return ts;
  }

  /** Reconstruct a v2 receipt from one IntentExecuted log; journal it if
   *  confirmed. Returns true iff a new entry was appended. */
  private async processLog(log: RawIntentLog, latestBlock: bigint | null): Promise<boolean> {
    const args = log.args;
    const txHash = log.transactionHash;
    const blockNumber = log.blockNumber;
    if (!args || !txHash || blockNumber === null || blockNumber === undefined) return false;
    if (
      latestBlock !== null &&
      latestBlock - blockNumber + 1n < BigInt(this.confirmations)
    ) {
      return false; // not deep enough yet — a later backfill/live pass will catch it
    }

    const tx = await this.publicClient.getTransaction({ hash: txHash });
    // The execution tx calls the registry, whose calldata wraps the real
    // target call: dig the signed Intent's payload out of the envelope so
    // swap decoding sees the router calldata, not verifyAndExecuteIntent.
    let innerCalldata: Hex = tx.input;
    let innerValue: bigint = tx.value;
    try {
      const decoded = decodeFunctionData({ abi: policyRegistryAbi, data: tx.input });
      if (decoded.functionName === "verifyAndExecuteIntent") {
        const intent = (decoded.args as unknown as [{ calldataPayload: Hex; value: bigint }])[0]!;
        innerCalldata = intent.calldataPayload;
        innerValue = intent.value;
      }
    } catch {
      /* not a registry envelope — decode the raw tx input as-is */
    }
    const swap = decodeSwapCalldata(innerCalldata, innerValue);

    const receipt: ComplianceReceipt = {
      policyId: args.policyId.toString(),
      owner: getAddress(args.owner),
      agent: getAddress(args.agent),
      targetContract: getAddress(args.target),
      functionSelector: args.selector.toLowerCase() as Hex,
      valueWei: args.value.toString(),
      nonce: args.nonce.toString(),
      intentHash: args.intentHash,
      registry: this.registryAddress,
      chainId: await this.chainId(),
      executedTxHash: txHash,
      blockNumber: blockNumber.toString(),
      timestamp: await this.blockTimestamp(blockNumber),
      tokenIn: swap.tokenIn,
      tokenAmount: swap.tokenAmount,
      tokenOut: swap.tokenOut,
      valid: true, // the event only persists if the execution tx succeeded
    };
    return this.journal.append({ receipt, status: "pending" });
  }

  /** Deterministic rebuild from logs (restart/backfill). Returns the
   *  number of newly journaled entries. */
  async backfill(fromBlock: bigint): Promise<number> {
    const latest = await this.publicClient.getBlockNumber();
    const logs = (await this.publicClient.getLogs({
      address: this.registryAddress,
      event: intentExecutedEvent,
      fromBlock,
      toBlock: "latest",
    })) as RawIntentLog[];
    let added = 0;
    for (const log of logs) {
      if (await this.processLog(log, latest)) added += 1;
    }
    return added;
  }

  /** Subscribe to live IntentExecuted logs. Returns the stop function.
   *  Uses viem's `watchContractEvent` (the typed subscription API);
   *  clients exposing only the older `watchEventLogs` name fall back. */
  start(): () => void {
    const onLogs = async (logs: readonly RawIntentLog[]): Promise<void> => {
      let latest: bigint | null = null;
      try {
        latest = await this.publicClient.getBlockNumber();
      } catch {
        latest = null;
      }
      for (const log of logs) {
        try {
          await this.processLog(log, latest);
        } catch {
          /* one bad log must not kill the subscription */
        }
      }
    };
    const client = this.publicClient as PublicClient & {
      watchEventLogs?: (params: unknown) => unknown;
    };
    let unsubscribe: unknown;
    if (typeof client.watchContractEvent === "function") {
      unsubscribe = client.watchContractEvent({
        address: this.registryAddress,
        abi: policyRegistryAbi,
        eventName: "IntentExecuted",
        onLogs: (logs) => void onLogs(logs as RawIntentLog[]),
      });
    } else if (typeof client.watchEventLogs === "function") {
      unsubscribe = client.watchEventLogs({
        address: this.registryAddress,
        abi: policyRegistryAbi,
        eventName: "IntentExecuted",
        onLogs,
      });
    } else {
      throw new Error("publicClient supports neither watchContractEvent nor watchEventLogs");
    }
    return () => {
      if (typeof unsubscribe === "function") unsubscribe();
      else if (unsubscribe && typeof (unsubscribe as Promise<unknown>).then === "function") {
        void (unsubscribe as Promise<() => void>).then((fn) => fn?.()).catch(() => undefined);
      }
    };
  }

  /**
   * Reorg guard: pending/anchoring entries whose execution receipt no
   * longer exists are marked `orphaned` (excluded from batches/scores).
   * Anchored entries are proven by inclusion and never orphaned.
   */
  async reconcileOrphans(): Promise<number> {
    const entries = await this.journal.list();
    let orphaned = 0;
    for (const e of entries) {
      if (e.status === "anchored" || e.status === "orphaned") continue;
      let receipt: unknown = null;
      let missing = false;
      try {
        receipt = await this.publicClient.getTransactionReceipt({ hash: e.receipt.executedTxHash });
      } catch (err) {
        if (isReceiptNotFound(err)) missing = true;
        else throw err;
      }
      if (missing || receipt === null || receipt === undefined) {
        await this.journal.update(e.receipt.executedTxHash, { status: "orphaned" });
        orphaned += 1;
      }
    }
    return orphaned;
  }
}

function isReceiptNotFound(err: unknown): boolean {
  const e = err as { name?: string; shortMessage?: string; message?: string };
  const hay = `${e?.name ?? ""} ${e?.shortMessage ?? ""} ${e?.message ?? ""}`.toLowerCase();
  return hay.includes("notfound") || hay.includes("not found");
}

// ---------------------------------------------------------------------------
// Orchestrator
// ---------------------------------------------------------------------------

export interface PipelineConfig {
  publicClient: PublicClient;
  registryAddress: Address;
  journal: ReceiptJournal;
  confirmations?: number;
  anchorAddress?: Address;
  walletClient?: WalletClient<Transport, Chain, Account>;
  batchSize?: number;
  maxAgeSeconds?: number;
  bundlesDir?: string;
  exportPath?: string;
  submitter?: AnchorSubmitter;
  findBatchByRoot?: FindBatchByRoot;
  nowSeconds?: () => number;
  /** Scheduler/orphan tick period in ms (default 60_000). */
  tickIntervalMs?: number;
  /** If set, backfill from this block on start (restart recovery). */
  fromBlock?: bigint;
  /** Near-cap alert webhook URL (passed through to the scheduler). */
  alertWebhookUrl?: string;
  /** Near-cap threshold percent (default 85 in the scheduler). */
  alertThresholdPercent?: number;
  /** Near-cap per-policy cooldown in ms (default 3_600_000). */
  alertCooldownMs?: number;
}

export interface PipelineHandle {
  stop(): void;
  indexer: IntentIndexer;
  scheduler: AnchorScheduler;
}

/**
 * Wire indexer → journal → scheduler and tick periodically:
 * orphan reconciliation → anchoring reconciliation → batch tick → export.
 * Returns a stop handle (clears the interval, unsubscribes the indexer).
 */
export function startPipeline(config: PipelineConfig): PipelineHandle {
  const indexer = new IntentIndexer({
    publicClient: config.publicClient,
    registryAddress: config.registryAddress,
    journal: config.journal,
    ...(config.confirmations !== undefined ? { confirmations: config.confirmations } : {}),
  });
  const scheduler = new AnchorScheduler({
    journal: config.journal,
    publicClient: config.publicClient,
    ...(config.anchorAddress ? { anchorAddress: config.anchorAddress } : {}),
    ...(config.walletClient ? { walletClient: config.walletClient } : {}),
    ...(config.batchSize !== undefined ? { batchSize: config.batchSize } : {}),
    ...(config.maxAgeSeconds !== undefined ? { maxAgeSeconds: config.maxAgeSeconds } : {}),
    ...(config.bundlesDir ? { bundlesDir: config.bundlesDir } : {}),
    ...(config.exportPath ? { exportPath: config.exportPath } : {}),
    ...(config.submitter ? { submitter: config.submitter } : {}),
    ...(config.findBatchByRoot ? { findBatchByRoot: config.findBatchByRoot } : {}),
    ...(config.nowSeconds ? { nowSeconds: config.nowSeconds } : {}),
    registryAddress: config.registryAddress,
    ...(config.alertWebhookUrl !== undefined ? { alertWebhookUrl: config.alertWebhookUrl } : {}),
    ...(config.alertThresholdPercent !== undefined
      ? { alertThresholdPercent: config.alertThresholdPercent }
      : {}),
    ...(config.alertCooldownMs !== undefined ? { alertCooldownMs: config.alertCooldownMs } : {}),
  });

  const tick = async (): Promise<void> => {
    try {
      await indexer.reconcileOrphans();
      await scheduler.reconcile();
      await scheduler.tick();
      await scheduler.writeExport();
    } catch (err) {
      console.error("[horkos pipeline] tick failed:", err instanceof Error ? err.message : err);
    }
  };

  const stopIndexing = indexer.start();
  void tick();
  if (config.fromBlock !== undefined) {
    void indexer
      .backfill(config.fromBlock)
      .then(async (n) => {
        if (n > 0) await scheduler.tick();
      })
      .catch((err) => console.error("[horkos pipeline] backfill failed:", err instanceof Error ? err.message : err));
  }
  const timer = setInterval(() => void tick(), config.tickIntervalMs ?? 60_000);
  (timer as { unref?: () => void }).unref?.();

  return {
    indexer,
    scheduler,
    stop() {
      clearInterval(timer);
      stopIndexing();
    },
  };
}
