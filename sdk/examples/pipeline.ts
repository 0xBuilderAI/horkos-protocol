/**
 * pipeline.ts — Phase 3 receipt pipeline daemon.
 *
 *   IntentExecuted logs → journal (JSONL) → Merkle batches → onchain anchor
 *   (or manual bundles) → receipts-export.json for the dashboard.
 *
 * Env (mirror sdk/.env.example style):
 *   HORKOS_REGISTRY_ADDRESS   deployed PolicyRegistry (required)
 *   HORKOS_RPC_URL            optional (default https://sepolia.base.org;
 *                             use http://127.0.0.1:8545 against Anvil)
 *   HORKOS_CHAIN_ID           optional (31337 ⇒ Anvil, else Base Sepolia)
 *   HORKOS_ANCHOR_ADDRESS     deployed ComplianceAnchor. With
 *                             HORKOS_PRIVATE_KEY ⇒ auto-anchoring; without
 *                             a key the scheduler writes manual bundles to
 *                             HORKOS_BUNDLES_DIR and stays read-only.
 *   HORKOS_PRIVATE_KEY        optional funded wallet key (NOT an owner key;
 *                             anchoring is permissionless — any funded
 *                             wallet may submit the root)
 *   HORKOS_JOURNAL_PATH       optional (default ./data/receipts-journal.jsonl)
 *   HORKOS_EXPORT_PATH        optional (default ./receipts-export.json)
 *   HORKOS_BUNDLES_DIR        optional (default ./bundles)
 *   HORKOS_BATCH_SIZE         optional (default 100)
 *   HORKOS_MAX_AGE_SECONDS    optional (default 3600)
 *   HORKOS_TICK_INTERVAL_MS   optional (default 60000)
 *   HORKOS_CONFIRMATIONS      optional (default 1; raise on Base Sepolia
 *                             if reorg depth matters to you)
 *   HORKOS_FROM_BLOCK         optional — backfill IntentExecuted logs from
 *                             this block on startup (restart recovery)
 *   HORKOS_ALERT_WEBHOOK_URL  optional — POST near-cap alerts here after
 *                             anchoring (JSON {event:"near_cap",...})
 *   HORKOS_ALERT_THRESHOLD_PERCENT optional (default 85)
 *   HORKOS_ALERT_COOLDOWN_MS  optional (default 3600000)
 *
 * Run:  cd sdk && npm install && npx tsx examples/pipeline.ts
 */
import { createPublicClient, createWalletClient, http, type Address, type Chain, type Hex } from "viem";
import { anvil, baseSepolia } from "viem/chains";
import { privateKeyToAccount } from "viem/accounts";
import { FileReceiptJournal, startPipeline } from "../src/pipeline";

function requireEnv(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`Missing env ${name} — see header of examples/pipeline.ts`);
  return v;
}

function optInt(name: string): number | undefined {
  const v = process.env[name];
  if (v === undefined || v === "") return undefined;
  const n = Number(v);
  if (!Number.isInteger(n) || n < 0) throw new Error(`Env ${name} must be a non-negative integer, got "${v}"`);
  return n;
}

function optNumber(name: string): number | undefined {
  const v = process.env[name];
  if (v === undefined || v === "") return undefined;
  const n = Number(v);
  if (!Number.isFinite(n) || n < 0) throw new Error(`Env ${name} must be a non-negative number, got "${v}"`);
  return n;
}

async function main() {
  const registry = requireEnv("HORKOS_REGISTRY_ADDRESS") as Address;
  const rpcUrl = process.env.HORKOS_RPC_URL ?? "https://sepolia.base.org";
  const chain: Chain = Number(process.env.HORKOS_CHAIN_ID ?? "") === anvil.id || rpcUrl.includes("127.0.0.1") || rpcUrl.includes("localhost")
    ? anvil
    : baseSepolia;
  const publicClient = createPublicClient({ chain, transport: http(rpcUrl) });

  const anchorAddress = (process.env.HORKOS_ANCHOR_ADDRESS ?? "") as Address | "";
  const privateKey = (process.env.HORKOS_PRIVATE_KEY ?? "") as Hex | "";
  const walletClient = privateKey
    ? createWalletClient({ account: privateKeyToAccount(privateKey), chain, transport: http(rpcUrl) })
    : undefined;
  if (walletClient && !anchorAddress) {
    throw new Error("HORKOS_PRIVATE_KEY set without HORKOS_ANCHOR_ADDRESS — set both for auto-anchoring, or neither for manual bundles");
  }

  const journalPath = process.env.HORKOS_JOURNAL_PATH ?? "./data/receipts-journal.jsonl";
  const journal = new FileReceiptJournal(journalPath);
  await journal.load();

  const alertThresholdPercent = optNumber("HORKOS_ALERT_THRESHOLD_PERCENT");
  const alertCooldownMs = optInt("HORKOS_ALERT_COOLDOWN_MS");
  const handle = startPipeline({
    publicClient,
    registryAddress: registry,
    journal,
    confirmations: optInt("HORKOS_CONFIRMATIONS") ?? 1,
    ...(anchorAddress ? { anchorAddress } : {}),
    ...(walletClient ? { walletClient } : {}),
    batchSize: optInt("HORKOS_BATCH_SIZE") ?? 100,
    maxAgeSeconds: optInt("HORKOS_MAX_AGE_SECONDS") ?? 3600,
    bundlesDir: process.env.HORKOS_BUNDLES_DIR ?? "./bundles",
    exportPath: process.env.HORKOS_EXPORT_PATH ?? "./receipts-export.json",
    tickIntervalMs: optInt("HORKOS_TICK_INTERVAL_MS") ?? 60000,
    ...(process.env.HORKOS_FROM_BLOCK ? { fromBlock: BigInt(process.env.HORKOS_FROM_BLOCK) } : {}),
    ...(process.env.HORKOS_ALERT_WEBHOOK_URL ? { alertWebhookUrl: process.env.HORKOS_ALERT_WEBHOOK_URL } : {}),
    ...(alertThresholdPercent !== undefined ? { alertThresholdPercent } : {}),
    ...(alertCooldownMs !== undefined ? { alertCooldownMs } : {}),
  });

  console.log(
    `[horkos pipeline] registry=${registry} chain=${chain.id} journal=${journalPath} ` +
      `mode=${walletClient ? "auto-anchor" : "manual-bundles"}`,
  );

  const shutdown = (signal: string) => {
    console.log(`[horkos pipeline] ${signal} — stopping`);
    handle.stop();
    process.exit(0);
  };
  process.on("SIGINT", () => shutdown("SIGINT"));
  process.on("SIGTERM", () => shutdown("SIGTERM"));
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
