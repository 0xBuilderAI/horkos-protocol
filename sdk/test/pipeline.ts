/**
 * pipeline test — run with: npm run test:pipeline
 * Covers: journal dedup + persistence, scheduler batching (threshold + age),
 * anchoring-state persisted before broadcast, manual write-once bundles +
 * markAnchoredManual, crash reconciliation by root, receipt export shape,
 * IntentIndexer backfill (swap decoding through the registry envelope) +
 * orphan reconciliation, the startPipeline wiring, and ERC-8004 evidence.
 * All chain access is faked — no RPC, no funds.
 */
import assert from "node:assert/strict";
import { mkdtemp, readFile, readdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { encodeFunctionData, type Hex } from "viem";
import { policyRegistryAbi } from "../src/abi";
import {
  buildValidationEvidence,
  getValidationStatus,
  submitValidationRequest,
} from "../src/erc8004";
import {
  AnchorScheduler,
  FileReceiptJournal,
  IntentIndexer,
  startPipeline,
  writeReceiptExport,
  type JournalEntry,
  type ReceiptJournal,
} from "../src/pipeline";
import {
  ComplianceMerkleTree,
  hashComplianceReceiptV2,
  verifyInclusion,
  ZERO_ADDRESS,
  type ComplianceReceipt,
} from "../src/receipts";

const now = Math.floor(Date.now() / 1000);
let seq = 0;
function mkReceipt(over: Partial<ComplianceReceipt> = {}): ComplianceReceipt {
  seq += 1;
  return {
    policyId: "1",
    owner: "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
    agent: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
    targetContract: "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
    functionSelector: "0xa9059cbb",
    valueWei: "0",
    nonce: String(seq),
    intentHash: ("0x" + seq.toString(16).padStart(2, "0").repeat(32)) as Hex,
    registry: "0x5FbDB2315678afecb367f032d93f642f64180aa3",
    chainId: 31337,
    executedTxHash: ("0x" + (0xa0 + seq).toString(16).repeat(32)) as Hex,
    blockNumber: "100",
    timestamp: now,
    tokenIn: ZERO_ADDRESS,
    tokenAmount: "0",
    tokenOut: ZERO_ADDRESS,
    valid: true,
    ...over,
  };
}
const entry = (r: ComplianceReceipt): JournalEntry => ({ receipt: r, status: "pending" });

const dir = await mkdtemp(join(tmpdir(), "horkos-pipeline-"));
const journalPath = join(dir, "journal.jsonl");

// --- Journal: dedup by txHash, update, persistence across instances --------
{
  const j = new FileReceiptJournal(journalPath);
  await j.load();
  const e = entry(mkReceipt());
  assert.equal(await j.append(e), true);
  assert.equal(await j.append(entry({ ...e.receipt })), false, "duplicate txHash must be rejected");
  assert.equal((await j.list()).length, 1);
  await j.update(e.receipt.executedTxHash, { status: "anchoring", batchRoot: ("0x" + "cd".repeat(32)) as Hex });
  const reloaded = new FileReceiptJournal(journalPath);
  const all = await reloaded.list();
  assert.equal(all.length, 1, "entry must persist (append-only replay)");
  assert.equal(all[0]!.status, "anchoring");
  assert.equal((await reloaded.list("anchoring")).length, 1);
  assert.equal((await reloaded.list("pending")).length, 0);
  await assert.rejects(() => reloaded.update(("0x" + "ff".repeat(32)) as Hex, { status: "pending" }), /unknown/);
}
console.log("journal OK — dedup, update, persistence");

// --- Scheduler manual mode: write-once bundle, markAnchoredManual ----------
{
  const jp = join(dir, "manual.jsonl");
  const bundlesDir = join(dir, "bundles");
  const exportPath = join(dir, "receipts-export.json");
  const journal: ReceiptJournal = new FileReceiptJournal(jp);
  const batch = [mkReceipt(), mkReceipt(), mkReceipt()];
  for (const r of batch) assert.equal(await journal.append(entry(r)), true);

  const scheduler = new AnchorScheduler({
    journal, batchSize: 3, maxAgeSeconds: 3600, bundlesDir, exportPath,
    nowSeconds: () => now,
  });
  const result = await scheduler.tick();
  assert.ok(result, "threshold reached → tick must act");
  assert.equal(result.manual, true);
  assert.equal(result.count, 3);
  const tree = new ComplianceMerkleTree(batch);
  assert.equal(result.root, tree.root);

  let entries = await journal.list();
  assert.ok(entries.every((e) => e.status === "anchoring"), "manual bundle persists anchoring state");
  assert.ok(entries.every((e) => e.batchRoot === tree.root && e.proof && e.leafIndex !== undefined));

  // Bundle written once; a repeat tick neither re-emits nor overwrites.
  const bundlePath = join(bundlesDir, `${tree.root}.json`);
  const bundleBefore = await readFile(bundlePath, "utf8");
  assert.equal(await scheduler.tick(), null, "nothing pending → no second bundle");
  assert.equal(await readFile(bundlePath, "utf8"), bundleBefore);
  assert.equal((await readdir(bundlesDir)).length, 1);

  // Operator submits themselves, then marks anchored — no wallet involved.
  assert.equal(await scheduler.markAnchoredManual(tree.root, 7), 3);
  entries = await journal.list();
  assert.ok(entries.every((e) => e.status === "anchored" && e.batchIndex === 7));

  // Export: every receipt carries a proof that verifies against the root.
  const exported = JSON.parse(await readFile(exportPath, "utf8")) as {
    version: number;
    receipts: {
      receipt: ComplianceReceipt; status: string; batchRoot: Hex | null;
      batchIndex: number | null; leafIndex: number | null; proof: Hex[];
    }[];
  };
  assert.equal(exported.version, 2);
  assert.equal(exported.receipts.length, 3);
  for (const row of exported.receipts) {
    assert.equal(row.status, "anchored");
    assert.equal(row.batchRoot, tree.root);
    assert.equal(row.batchIndex, 7);
    assert.ok(row.leafIndex !== null);
    assert.ok(
      verifyInclusion(hashComplianceReceiptV2(row.receipt), row.proof, row.batchRoot),
      "exported proof must verify against the batch root",
    );
  }
}
console.log("manual scheduler OK — bundle once, manual mark, export proofs verify");

// --- Scheduler triggers: below both thresholds acts on nothing; age fires --
{
  const journal = new FileReceiptJournal(join(dir, "age.jsonl"));
  await journal.append(entry(mkReceipt({ timestamp: now - 7200 })));
  await journal.append(entry(mkReceipt({ timestamp: now - 7200 })));
  const scheduler = new AnchorScheduler({
    journal, batchSize: 100, maxAgeSeconds: 3600, nowSeconds: () => now,
  });
  const acted = await scheduler.tick();
  assert.ok(acted && acted.count === 2, "oldest pending age ≥ maxAge must trigger a batch");

  const young = new FileReceiptJournal(join(dir, "young.jsonl"));
  await young.append(entry(mkReceipt({ timestamp: now })));
  const quiet = new AnchorScheduler({ journal: young, batchSize: 100, maxAgeSeconds: 3600, nowSeconds: () => now });
  assert.equal(await quiet.tick(), null, "below threshold and young → no batch");
  assert.equal((await young.list())[0]!.status, "pending");
}
console.log("scheduler triggers OK — count threshold, age threshold, quiet tick");

// --- Scheduler auto mode: anchoring persisted BEFORE broadcast -------------
{
  const exportPath = join(dir, "auto-export.json");
  const journal = new FileReceiptJournal(join(dir, "auto.jsonl"));
  const batch = [mkReceipt(), mkReceipt()];
  for (const r of batch) await journal.append(entry(r));

  let submitCalls = 0;
  let statusAtBroadcast: string[] = [];
  let rootAtBroadcast: (Hex | undefined)[] = [];
  const scheduler = new AnchorScheduler({
    journal, batchSize: 2, maxAgeSeconds: 3600, exportPath, nowSeconds: () => now,
    submitter: async ({ root }) => {
      submitCalls += 1;
      // The crash-safety invariant: by broadcast time the journal must
      // already hold anchoring+root+proofs, so a crash here reconciles
      // by root instead of double-anchoring blind.
      const snap = await journal.list();
      statusAtBroadcast = snap.map((e) => e.status);
      rootAtBroadcast = snap.map((e) => e.batchRoot);
      assert.ok(snap.every((e) => e.proof && e.leafIndex !== undefined));
      return { txHash: ("0x" + "ab".repeat(32)) as Hex, root, batchIndex: 3 };
    },
  });
  const acted = await scheduler.tick();
  assert.ok(acted && !acted.manual);
  assert.equal(submitCalls, 1);
  assert.deepEqual(statusAtBroadcast, ["anchoring", "anchoring"]);
  assert.deepEqual(rootAtBroadcast, [acted.root, acted.root]);
  const entries = await journal.list();
  assert.ok(entries.every((e) => e.status === "anchored" && e.batchIndex === 3));
  assert.ok(entries.every((e) => e.anchorTxHash === ("0x" + "ab".repeat(32))));
  const exported = JSON.parse(await readFile(exportPath, "utf8"));
  assert.equal(exported.version, 2);
  assert.ok(exported.receipts.every((r: { status: string }) => r.status === "anchored"));
}
console.log("auto scheduler OK — anchoring persisted before broadcast");

// --- Crash reconciliation: anchoring entries mark anchored by root ---------
{
  const journal = new FileReceiptJournal(join(dir, "crash.jsonl"));
  const batch = [mkReceipt(), mkReceipt()];
  for (const r of batch) await journal.append(entry(r));
  const tree = new ComplianceMerkleTree(batch);
  // Simulate: scheduler persisted anchoring+root, broadcast mined, process died.
  for (let i = 0; i < batch.length; i++) {
    await journal.update(batch[i]!.executedTxHash, {
      status: "anchoring", batchRoot: tree.root, leafIndex: i, proof: tree.getProof(i),
    });
  }
  let submitCalls = 0;
  const fakePublic = {
    getLogs: async () => [
      {
        args: { root: tree.root, batchIndex: 5n, receiptCount: 2n, firstReceiptIndex: 0n, submitter: batch[0]!.owner },
        transactionHash: ("0x" + "99".repeat(32)) as Hex,
      },
    ],
  };
  const scheduler = new AnchorScheduler({
    journal, publicClient: fakePublic as never, anchorAddress: batch[0]!.registry,
    submitter: async () => { submitCalls += 1; throw new Error("must not re-submit during reconcile"); },
  });
  assert.equal(await scheduler.reconcile(), 2);
  assert.equal(submitCalls, 0, "reconciliation must not re-broadcast");
  const entries = await journal.list();
  assert.equal(entries.length, 2, "reconciliation must not double-count receipts");
  assert.ok(entries.every((e) => e.status === "anchored" && e.batchIndex === 5));
  assert.equal(await scheduler.reconcile(), 0, "second reconcile is a no-op");
}
console.log("crash reconciliation OK — anchored by root, no re-submit, no double-count");

// --- Standalone export helper shape -----------------------------------------
{
  const out = join(dir, "standalone-export.json");
  const r = mkReceipt();
  await writeReceiptExport(
    [{ receipt: r, status: "pending" }],
    out,
  );
  const exported = JSON.parse(await readFile(out, "utf8"));
  assert.equal(exported.version, 2);
  assert.deepEqual(exported.receipts[0], {
    receipt: r, status: "pending", batchRoot: null, batchIndex: null, leafIndex: null, proof: [],
  });
}
console.log("export helper OK — version 2 shape, nulls for unanchored");

// --- IntentIndexer backfill: registry envelope → decoded swap receipt -------
const ROUTER: Hex = "0x9999999999999999999999999999999999999999";
const TOK_IN = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48" as const;
const TOK_OUT = "0x1111111111111111111111111111111111111111" as const;
const routerAbi = [
  {
    type: "function", name: "swapExactTokensForTokens", stateMutability: "nonpayable",
    inputs: [
      { name: "amountIn", type: "uint256" }, { name: "amountOutMin", type: "uint256" },
      { name: "path", type: "address[]" }, { name: "to", type: "address" }, { name: "deadline", type: "uint256" },
    ],
    outputs: [],
  },
] as const;

function fakeChainWithSwapLog() {
  const swapCalldata = encodeFunctionData({
    abi: routerAbi, functionName: "swapExactTokensForTokens",
    args: [777000n, 1n, [TOK_IN, TOK_OUT], "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266", 2000000000n],
  });
  const registry = "0x5FbDB2315678afecb367f032d93f642f64180aa3" as const;
  const owner = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266" as const;
  const agent = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8" as const;
  const txHash = ("0x" + "42".repeat(32)) as Hex;
  const intent = {
    policyId: 9n, targetContract: ROUTER, functionSelector: "0x38ed1739" as Hex,
    calldataPayload: swapCalldata, value: 0n, timestamp: 2000000000n, nonce: 12345n,
  };
  const input = encodeFunctionData({
    abi: policyRegistryAbi, functionName: "verifyAndExecuteIntent",
    args: [intent, ("0x" + "55".repeat(65)) as Hex],
  });
  const log = {
    args: {
      policyId: 9n, owner, agent, target: ROUTER, selector: "0x38ed1739" as Hex,
      value: 0n, nonce: 12345n, intentHash: ("0x" + "77".repeat(32)) as Hex,
    },
    transactionHash: txHash,
    blockNumber: 50n,
  };
  const client = {
    chain: { id: 31337 },
    getBlockNumber: async () => 100n,
    getBlock: async () => ({ timestamp: 1700000100n, number: 50n }),
    getLogs: async () => [log],
    getTransaction: async () => ({ input, value: 0n, hash: txHash }),
    getTransactionReceipt: async () => ({ status: "success" }),
    watchContractEvent: () => () => {},
  };
  return { client, registry, txHash, owner, agent };
}

{
  const { client, registry, txHash, owner, agent } = fakeChainWithSwapLog();
  const journal = new FileReceiptJournal(join(dir, "indexer.jsonl"));
  const indexer = new IntentIndexer({
    publicClient: client as never, registryAddress: registry, journal, confirmations: 1,
  });
  assert.equal(await indexer.backfill(0n), 1);
  assert.equal(await indexer.backfill(0n), 0, "re-backfill dedups by txHash");
  const [e] = await journal.list();
  assert.ok(e);
  assert.equal(e.status, "pending");
  assert.equal(e.receipt.executedTxHash, txHash);
  assert.equal(e.receipt.policyId, "9");
  assert.equal(e.receipt.owner, owner);
  assert.equal(e.receipt.agent, agent);
  assert.equal(e.receipt.targetContract, ROUTER);
  assert.equal(e.receipt.registry.toLowerCase(), registry.toLowerCase());
  assert.equal(e.receipt.chainId, 31337);
  assert.equal(e.receipt.blockNumber, "50");
  assert.equal(e.receipt.timestamp, 1700000100);
  assert.equal(e.receipt.tokenIn.toLowerCase(), TOK_IN.toLowerCase());
  assert.equal(e.receipt.tokenOut.toLowerCase(), TOK_OUT.toLowerCase());
  assert.equal(e.receipt.tokenAmount, "777000");
  assert.equal(e.receipt.valid, true);

  // Confirmation threshold: block 50 with 60 confirmations required at tip 100 → held back.
  const strictJournal = new FileReceiptJournal(join(dir, "indexer-strict.jsonl"));
  const strict = new IntentIndexer({
    publicClient: client as never, registryAddress: registry, journal: strictJournal, confirmations: 60,
  });
  assert.equal(await strict.backfill(0n), 0, "insufficient confirmations must not journal");
}
console.log("indexer backfill OK — swap decoded through registry envelope, confirmations gate");

// --- Orphan reconciliation ---------------------------------------------------
{
  const { client, registry } = fakeChainWithSwapLog();
  const journal = new FileReceiptJournal(join(dir, "orphans.jsonl"));
  const lost = mkReceipt();
  const safe = mkReceipt();
  await journal.append(entry(lost));
  await journal.append(entry(safe));
  await journal.update(safe.executedTxHash, { status: "anchored", batchRoot: ("0x" + "cd".repeat(32)) as Hex, batchIndex: 1 });
  const orphanClient = {
    ...client,
    getTransactionReceipt: async ({ hash }: { hash: Hex }) => {
      if (hash === lost.executedTxHash) {
        throw new Error("TransactionReceiptNotFoundError: receipt not found");
      }
      return { status: "success" };
    },
  };
  const indexer = new IntentIndexer({
    publicClient: orphanClient as never, registryAddress: registry, journal,
  });
  assert.equal(await indexer.reconcileOrphans(), 1);
  const byHash = new Map((await journal.list()).map((e) => [e.receipt.executedTxHash, e.status]));
  assert.equal(byHash.get(lost.executedTxHash), "orphaned", "reorged-out tx must be orphaned");
  assert.equal(byHash.get(safe.executedTxHash), "anchored", "anchored entries are never orphaned");
}
console.log("orphan reconciliation OK");

// --- startPipeline wiring smoke ----------------------------------------------
{
  const { client, registry } = fakeChainWithSwapLog();
  const journal = new FileReceiptJournal(join(dir, "pipeline-smoke.jsonl"));
  await journal.append(entry(mkReceipt()));
  let stopped = false;
  const liveClient = {
    ...client,
    watchContractEvent: () => () => { stopped = true; },
  };
  const handle = startPipeline({
    publicClient: liveClient as never, registryAddress: registry, journal,
    batchSize: 1, maxAgeSeconds: 3600, tickIntervalMs: 5, nowSeconds: () => now,
  });
  // Initial tick runs promptly; poll briefly for the manual bundle state.
  let status: string | undefined;
  for (let i = 0; i < 100 && status !== "anchoring"; i++) {
    await new Promise((r) => setTimeout(r, 10));
    status = (await journal.list())[0]?.status;
  }
  assert.equal(status, "anchoring", "startPipeline tick must drive the scheduler");
  handle.stop();
  assert.equal(stopped, true, "stop() must unsubscribe the indexer");
}
console.log("startPipeline OK — wiring + stop handle");

// --- ERC-8004 evidence ---------------------------------------------------------
{
  const batch = [mkReceipt(), mkReceipt()];
  const tree = new ComplianceMerkleTree(batch);
  const validator = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8" as const;
  const evidence = buildValidationEvidence({ tree, agentId: 42n, validatorAddress: validator });
  assert.equal(evidence.agentId, 42n);
  assert.equal(evidence.validatorAddress, validator);
  assert.equal(evidence.requestHash, tree.root, "evidence pointer is the anchored root");
  assert.equal(evidence.requestURI, `horkos://batch/${tree.root}`);
  const custom = buildValidationEvidence({
    tree, agentId: "7", validatorAddress: validator, requestURI: "ipfs://evidence-meta",
  });
  assert.equal(custom.agentId, 7n);
  assert.equal(custom.requestURI, "ipfs://evidence-meta");

  let written: { functionName?: string; args?: unknown[]; address?: string } = {};
  const fakeWallet = {
    account: { address: validator },
    chain: { id: 31337 },
    writeContract: async (params: typeof written) => {
      written = params;
      return ("0x" + "e1".repeat(32)) as Hex;
    },
  };
  const tx = await submitValidationRequest({
    walletClient: fakeWallet as never, validationRegistry: "0x0000000000000000000000000000000000008004" as never,
    evidence,
  });
  assert.equal(tx, ("0x" + "e1".repeat(32)));
  assert.equal(written.functionName, "validationRequest");
  assert.deepEqual(written.args, [42n, validator, `horkos://batch/${tree.root}`, tree.root]);

  const okClient = { readContract: async () => [true, 88n] };
  assert.deepEqual(
    await getValidationStatus({
      publicClient: okClient as never, validationRegistry: "0x0000000000000000000000000000000000008004" as never,
      agentId: 42n, validatorAddress: validator,
    }),
    { registered: true, score: 88 },
  );
  const emptyClient = { readContract: async () => [false, 0n] };
  assert.deepEqual(
    await getValidationStatus({
      publicClient: emptyClient as never, validationRegistry: "0x0000000000000000000000000000000000008004" as never,
      agentId: 42n, validatorAddress: validator,
    }),
    { registered: false, score: 0 },
  );
  const driftClient = { readContract: async () => { throw new Error("function selector not recognized"); } };
  assert.deepEqual(
    await getValidationStatus({
      publicClient: driftClient as never, validationRegistry: "0x0000000000000000000000000000000000008004" as never,
      agentId: 42n, validatorAddress: validator,
    }),
    { registered: false, score: null },
  );
}
console.log("ERC-8004 OK — evidence builder, submit, defensive status read");

// --- Near-cap alerts: threshold, silence, cooldown, failure, no-webhook ---
{
  const origFetch = globalThis.fetch;
  const fakeSubmitter = async ({ root }: { root: Hex }) => ({
    txHash: ("0x" + "ab".repeat(32)) as Hex, root, batchIndex: 9,
  });
  const alertClient = (spent: bigint, cap: bigint) => ({
    readContract: async ({ functionName }: { functionName: string }) =>
      functionName === "spentInCurrentWindow"
        ? spent
        : { maxSpendPerDay: cap, maxSpendPerTx: cap, spentInWindow: spent },
  });
  const REG = "0x5FbDB2315678afecb367f032d93f642f64180aa3" as const;

  // Threshold crossing fires exactly once per batch (unique policyId).
  {
    const journal = new FileReceiptJournal(join(dir, "alert-fire.jsonl"));
    await journal.append(entry(mkReceipt({ policyId: "7" })));
    await journal.append(entry(mkReceipt({ policyId: "7" })));
    const calls: { url: unknown; init?: RequestInit | undefined }[] = [];
    globalThis.fetch = (async (url: unknown, init?: RequestInit) => {
      calls.push({ url, init });
      return { ok: true, status: 200 } as Response;
    }) as typeof fetch;
    try {
      const scheduler = new AnchorScheduler({
        journal, publicClient: alertClient(900n, 1000n) as never, registryAddress: REG,
        alertWebhookUrl: "https://alerts.example.test/hook",
        batchSize: 2, maxAgeSeconds: 3600, nowSeconds: () => now, submitter: fakeSubmitter,
      });
      const acted = await scheduler.tick();
      assert.ok(acted && !acted.manual, "alert tick must still anchor");
      assert.equal(calls.length, 1, "two receipts, one policy → exactly one alert");
      assert.equal(calls[0]!.url, "https://alerts.example.test/hook");
      assert.equal(calls[0]!.init?.method, "POST");
      const body = JSON.parse(String(calls[0]!.init?.body));
      assert.equal(body.event, "near_cap");
      assert.equal(body.policyId, "7");
      assert.equal(body.spent, "900");
      assert.equal(body.cap, "1000");
      assert.equal(body.percent, 90);
      assert.equal(typeof body.timestamp, "number");
      assert.ok((await journal.list()).every((e) => e.status === "anchored"));
    } finally {
      globalThis.fetch = origFetch;
    }
  }

  // Below threshold: silent. Cooldown (short) suppresses then re-fires.
  {
    const journal = new FileReceiptJournal(join(dir, "alert-quiet.jsonl"));
    await journal.append(entry(mkReceipt({ policyId: "8" })));
    const calls: { body?: string }[] = [];
    globalThis.fetch = (async (_url: unknown, init?: RequestInit) => {
      calls.push({ body: init?.body as string });
      return { ok: true, status: 200 } as Response;
    }) as typeof fetch;
    try {
      const quiet = new AnchorScheduler({
        journal, publicClient: alertClient(500n, 1000n) as never, registryAddress: REG,
        alertWebhookUrl: "https://alerts.example.test/hook",
        batchSize: 1, maxAgeSeconds: 3600, nowSeconds: () => now, submitter: fakeSubmitter,
      });
      await quiet.tick();
      assert.equal(calls.length, 0, "50% spent is below the 85% default → silent");
    } finally {
      globalThis.fetch = origFetch;
    }

    const journal2 = new FileReceiptJournal(join(dir, "alert-cooldown.jsonl"));
    globalThis.fetch = (async (_url: unknown, init?: RequestInit) => {
      calls.push({ body: init?.body as string });
      return { ok: true, status: 200 } as Response;
    }) as typeof fetch;
    try {
      const scheduler = new AnchorScheduler({
        journal: journal2, publicClient: alertClient(900n, 1000n) as never, registryAddress: REG,
        alertWebhookUrl: "https://alerts.example.test/hook", alertCooldownMs: 20,
        batchSize: 1, maxAgeSeconds: 3600, nowSeconds: () => now, submitter: fakeSubmitter,
      });
      await journal2.append(entry(mkReceipt({ policyId: "9" })));
      await scheduler.tick();
      assert.equal(calls.length, 1);
      await journal2.append(entry(mkReceipt({ policyId: "9" })));
      await scheduler.tick();
      assert.equal(calls.length, 1, "repeat within cooldown must be suppressed");
      await new Promise((r) => setTimeout(r, 30));
      await journal2.append(entry(mkReceipt({ policyId: "9" })));
      await scheduler.tick();
      assert.equal(calls.length, 2, "alert fires again after cooldown elapses");
    } finally {
      globalThis.fetch = origFetch;
    }
  }

  // Fetch failure never throws and anchoring still completes.
  {
    const journal = new FileReceiptJournal(join(dir, "alert-fail.jsonl"));
    await journal.append(entry(mkReceipt({ policyId: "10" })));
    globalThis.fetch = (async () => {
      throw new Error("webhook down");
    }) as typeof fetch;
    const origError = console.error;
    let logged = 0;
    console.error = () => { logged += 1; };
    try {
      const scheduler = new AnchorScheduler({
        journal, publicClient: alertClient(950n, 1000n) as never, registryAddress: REG,
        alertWebhookUrl: "https://alerts.example.test/hook",
        batchSize: 1, maxAgeSeconds: 3600, nowSeconds: () => now, submitter: fakeSubmitter,
      });
      const acted = await scheduler.tick();
      assert.ok(acted && !acted.manual, "fetch failure must not break anchoring");
      assert.equal((await journal.list())[0]!.status, "anchored");
      assert.ok(logged >= 1, "fetch failure must be logged to stderr");
    } finally {
      globalThis.fetch = origFetch;
      console.error = origError;
    }
  }

  // No webhook configured: behavior unchanged, fetch untouched.
  {
    const journal = new FileReceiptJournal(join(dir, "alert-none.jsonl"));
    await journal.append(entry(mkReceipt({ policyId: "11" })));
    let fetchCalls = 0;
    globalThis.fetch = (async () => {
      fetchCalls += 1;
      return { ok: true, status: 200 } as Response;
    }) as typeof fetch;
    try {
      const scheduler = new AnchorScheduler({
        journal, publicClient: alertClient(990n, 1000n) as never, registryAddress: REG,
        batchSize: 1, maxAgeSeconds: 3600, nowSeconds: () => now, submitter: fakeSubmitter,
      });
      const acted = await scheduler.tick();
      assert.ok(acted && !acted.manual);
      assert.equal(fetchCalls, 0, "no webhook URL → no alert POST");
      assert.equal((await journal.list())[0]!.status, "anchored");
    } finally {
      globalThis.fetch = origFetch;
    }
  }
}
console.log("near-cap alerts OK — threshold once, below silent, cooldown, failure-safe, no-webhook unchanged");

console.log("pipeline OK — all suites passed");
