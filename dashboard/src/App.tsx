/**
 * App.tsx — Horkos public agent-account dashboard (spec §5.4).
 *
 * Read-only by design: no wallet connection, no backend calls except
 * view RPC reads and fetching the receipts export URL. Receipt inclusion
 * is verified entirely in the browser (see lib/verify.ts) — the receipts
 * file is treated as fully untrusted, so a tampered receipt fails its
 * Verify check no matter who served the file.
 *
 * Inputs can come from URL query params
 * (?registry=&anchor=&policyId=&rpc=&receipts=&zkVerifier=) or VITE_* env defaults.
 */
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  createPublicClient,
  createWalletClient,
  custom,
  formatEther,
  http,
  isAddress,
  parseEventLogs,
  type Address,
  type Hex,
} from "viem";
import { baseSepolia } from "viem/chains";
import { complianceAnchorReadAbi, policyRegistryReadAbi } from "./lib/abi";
import { computeAgentScoreLocal } from "./lib/score";
import type { BatchView, PolicyView, ReceiptExport, ReceiptExportEntry } from "./lib/types";
import { verifyReceiptLocal, type ReceiptVerification } from "./lib/verify";
import { verifyZkProofOnchain, type ZkVerificationResult } from "./lib/zk";
import { Badge } from "./components/ui/badge";
import { Button } from "./components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogTitle } from "./components/ui/dialog";
import { Input } from "./components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "./components/ui/select";
import { Skeleton } from "./components/ui/skeleton";
import {
  activityByDay, allowancePercent, capFleetIds, chainName, expiryTimestampFromDays, explorerAddressUrl, explorerTxUrl,
  humanAction, isNearCap, latestPolicyIds, mergePolicyIds, merkleSteps, moduleReadAbi, policyIdsFromReceipts,
  policyRegistryWriteAbi, policyStatus, portfolioReadAbi, type ModuleCard,
} from "./lib/policy";
import {
  chainForRpc, connectInjectedWallet, getInjectedProvider, parseCapEther,
  shortErrorMessage, validatePolicyDraft,
} from "./lib/wallet";
import { generateGovernanceReport } from "./lib/report";

const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

function initialParams() {
  const q = new URLSearchParams(window.location.search);
  const hashId = window.location.hash.match(/^#\/agent\/(\d+)$/)?.[1] ?? "";
  const env = import.meta.env;
  return {
    registry: q.get("registry") || env.VITE_REGISTRY_ADDRESS || "",
    anchor: q.get("anchor") || env.VITE_ANCHOR_ADDRESS || "",
    policyId: hashId || q.get("policyId") || env.VITE_POLICY_ID || "",
    rpc: q.get("rpc") || env.VITE_RPC_URL || baseSepolia.rpcUrls.default.http[0]!,
    receiptsUrl: q.get("receipts") || env.VITE_RECEIPTS_URL || "",
    zkVerifier: q.get("zkVerifier") || env.VITE_ZK_VERIFIER || "",
  };
}

function short(v: string | null | undefined, n = 10): string {
  if (!v) return "—";
  return v.length > n * 2 + 1 ? `${v.slice(0, n)}…${v.slice(-6)}` : v;
}

function fmtTs(seconds: bigint | number | string): string {
  const n = Number(seconds);
  if (!n) return "—";
  return `${n} (${new Date(n * 1000).toISOString()})`;
}

function isReceiptExport(v: unknown): v is ReceiptExport {
  if (typeof v !== "object" || v === null) return false;
  const c = v as { version?: unknown; receipts?: unknown };
  return c.version === 2 && Array.isArray(c.receipts);
}

/** Horkos aperture mark — geometric eye of concentric arcs (the verifier's gaze, abstracted). */
function ApertureMark() {
  return (
    <svg className="brand-eye" width="38" height="38" viewBox="0 0 48 48" role="img" aria-label="Horkos mark">
      <circle cx="24" cy="24" r="21" fill="none" stroke="currentColor" strokeWidth="1.3" opacity="0.45" />
      <path d="M7 24Q24 9 41 24Q24 39 7 24Z" fill="none" stroke="currentColor" strokeWidth="1.8" />
      <circle cx="24" cy="24" r="5" fill="#00a9ff" />
      <path d="M24 3v4M13 6.5l2 3.4M35 6.5l-2 3.4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" opacity="0.8" />
    </svg>
  );
}

export default function App() {
  const [init] = useState(initialParams);
  const [registry, setRegistry] = useState(init.registry);
  const [anchor, setAnchor] = useState(init.anchor);
  const [policyId, setPolicyId] = useState(init.policyId);
  const [rpc, setRpc] = useState(init.rpc);
  const [receiptsUrl, setReceiptsUrl] = useState(init.receiptsUrl);

  const [policy, setPolicy] = useState<PolicyView | null>(null);
  const [modules, setModules] = useState<Address[] | null>(null);
  const [spentWindow, setSpentWindow] = useState<bigint | null>(null);
  const [remaining, setRemaining] = useState<bigint | null>(null);
  const [policyBalance, setPolicyBalance] = useState<bigint | null>(null);
  const [policyError, setPolicyError] = useState<string | null>(null);
  const [policyLoading, setPolicyLoading] = useState(false);

  const [batches, setBatches] = useState<BatchView[]>([]);
  const [batchError, setBatchError] = useState<string | null>(null);
  const [totalAnchored, setTotalAnchored] = useState<bigint | null>(null);

  const [receiptExport, setReceiptExport] = useState<ReceiptExport | null>(null);
  const [receiptsError, setReceiptsError] = useState<string | null>(null);
  const [receiptsSource, setReceiptsSource] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);
  const [verifications, setVerifications] = useState<Record<number, ReceiptVerification>>({});

  const [zkVerifier, setZkVerifier] = useState(init.zkVerifier);
  const [zkProofText, setZkProofText] = useState("");
  const [zkDragging, setZkDragging] = useState(false);
  const [zkResult, setZkResult] = useState<ZkVerificationResult | null>(null);
  const [zkLoading, setZkLoading] = useState(false);

  // Fleet (Phase 5): one health row per found policy ID, from onchain reads only.
  const [fleetRows, setFleetRows] = useState<
    { policyId: string; policy: PolicyView | null; spent: bigint | null; remaining: bigint | null; balance: bigint | null }[]
  >([]);
  const [fleetLoading, setFleetLoading] = useState(false);
  const [fleetError, setFleetError] = useState<string | null>(null);

  const [lookupAddr, setLookupAddr] = useState("");
  const [heroQuery, setHeroQuery] = useState("");
  const [zkAdvanced, setZkAdvanced] = useState(false);
  const [lookupIds, setLookupIds] = useState<bigint[] | null>(null);
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [lookupLoading, setLookupLoading] = useState(false);
  const [moduleViews, setModuleViews] = useState<ModuleCard[] | null>(null);
  const [netStatus, setNetStatus] = useState<{ chainId: number; block: bigint; ok: boolean } | null>(null);
  const [receiptQuery, setReceiptQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [tokenFilter, setTokenFilter] = useState("");
  const [selectedIdx, setSelectedIdx] = useState<number | null>(null);
  const [view, setView] = useState<"overview" | "receipts" | "batches" | "zk" | "how">("overview");
  const [showSettings, setShowSettings] = useState(false);

  const client = useMemo(
    () => createPublicClient({ chain: chainForRpc(rpc), transport: http(rpc || undefined) }),
    [rpc],
  );

  const loadPolicy = useCallback(async (idOverride?: bigint) => {
    setPolicy(null);
    setPolicyError(null);
    if (!isAddress(registry)) {
      setPolicyError("Enter a valid PolicyRegistry address to load policy state.");
      return;
    }
    let id: bigint;
    try {
      id = idOverride ?? BigInt(policyId || "0");
    } catch {
      setPolicyError("Policy ID must be a non-negative integer.");
      return;
    }
    setPolicyLoading(true);
    try {
      const [p, spent, rem, bal] = await Promise.all([
        client.readContract({ address: registry, abi: policyRegistryReadAbi, functionName: "getPolicy", args: [id] }),
        client.readContract({ address: registry, abi: policyRegistryReadAbi, functionName: "spentInCurrentWindow", args: [id] }),
        client.readContract({ address: registry, abi: policyRegistryReadAbi, functionName: "remainingDailyAllowance", args: [id] }),
        client.readContract({ address: registry, abi: policyRegistryReadAbi, functionName: "policyBalance", args: [id] }),
      ]);
      setPolicy(p as PolicyView);
      setSpentWindow(spent);
      setRemaining(rem);
      setPolicyBalance(bal);
      setPolicyId(id.toString());
      if (typeof window !== "undefined") window.history.replaceState(null, "", `#/agent/${id}`);
      // Modules list is best-effort ("if readable" per spec §5.4).
      try {
        const mods = await client.readContract({
          address: registry,
          abi: policyRegistryReadAbi,
          functionName: "getPolicyModules",
          args: [id],
        });
        setModules([...mods]);
      } catch {
        setModules(null);
      }
    } catch (err) {
      setPolicyError(`Policy read failed: ${err instanceof Error ? err.message.split("\n")[0] : String(err)}`);
    } finally {
      setPolicyLoading(false);
    }
  }, [client, registry, policyId]);

  const loadBatches = useCallback(async () => {
    setBatchError(null);
    setBatches([]);
    if (!isAddress(anchor)) {
      setBatchError("Enter a valid ComplianceAnchor address to load batches.");
      return;
    }
    try {
      const count = await client.readContract({
        address: anchor,
        abi: complianceAnchorReadAbi,
        functionName: "batchCount",
      });
      try {
        setTotalAnchored(
          await client.readContract({ address: anchor, abi: complianceAnchorReadAbi, functionName: "totalReceiptsAnchored" }),
        );
      } catch {
        setTotalAnchored(null);
      }
      const out: BatchView[] = [];
      for (let i = 0n; i < count; i++) {
        const b = await client.readContract({
          address: anchor,
          abi: complianceAnchorReadAbi,
          functionName: "getBatch",
          args: [i],
        });
        out.push({ batchIndex: i, ...(b as Omit<BatchView, "batchIndex">) });
      }
      setBatches(out.reverse());
    } catch (err) {
      setBatchError(`Batch read failed: ${err instanceof Error ? err.message.split("\n")[0] : String(err)}`);
    }
  }, [client, anchor]);

  // --- Phase 6: network home (best-effort, each read independent) ---
  const [netPolicyCount, setNetPolicyCount] = useState<bigint | null>(null);
  const [netBatchCount, setNetBatchCount] = useState<bigint | null>(null);
  const [netTotalAnchored, setNetTotalAnchored] = useState<bigint | null>(null);

  const loadNetworkHome = useCallback(async () => {
    if (isAddress(registry)) {
      try {
        setNetPolicyCount(
          await client.readContract({ address: registry, abi: policyRegistryWriteAbi, functionName: "policyCount" }),
        );
      } catch {
        setNetPolicyCount(null);
      }
    } else {
      setNetPolicyCount(null);
    }
    if (isAddress(anchor)) {
      try {
        setNetBatchCount(
          await client.readContract({ address: anchor, abi: complianceAnchorReadAbi, functionName: "batchCount" }),
        );
      } catch {
        setNetBatchCount(null);
      }
      try {
        setNetTotalAnchored(
          await client.readContract({ address: anchor, abi: complianceAnchorReadAbi, functionName: "totalReceiptsAnchored" }),
        );
      } catch {
        setNetTotalAnchored(null);
      }
    } else {
      setNetBatchCount(null);
      setNetTotalAnchored(null);
    }
  }, [client, registry, anchor]);

  // Debounced: registry/anchor/RPC inputs call this on every keystroke.
  useEffect(() => {
    const t = setTimeout(() => void loadNetworkHome(), 500);
    return () => clearTimeout(t);
  }, [loadNetworkHome]);

  // --- Phase 6: policy-creation wizard (injected wallet, validated first) ---
  const [wizardOpen, setWizardOpen] = useState(() => !init.policyId);
  const [hasInjectedWallet] = useState(() => getInjectedProvider() != null);
  const [walletAddress, setWalletAddress] = useState<Address | null>(null);
  const [walletChainId, setWalletChainId] = useState<number | null>(null);
  const [walletError, setWalletError] = useState<string | null>(null);
  const [wAgent, setWAgent] = useState("");
  const [wPerTx, setWPerTx] = useState("0.1");
  const [wPerDay, setWPerDay] = useState("0.5");
  const [wTargets, setWTargets] = useState("");
  const [wExpiryDays, setWExpiryDays] = useState("30");
  const [wDeposit, setWDeposit] = useState("");
  const [wizardBusy, setWizardBusy] = useState(false);
  const [wizardStatus, setWizardStatus] = useState<string | null>(null);
  const [wizardError, setWizardError] = useState<string | null>(null);
  const [wizardAttempted, setWizardAttempted] = useState(false);

  const wizardDraft = useMemo(
    () => ({ agent: wAgent, perTxEther: wPerTx, perDayEther: wPerDay, targetsText: wTargets, expiryDays: wExpiryDays }),
    [wAgent, wPerTx, wPerDay, wTargets, wExpiryDays],
  );
  const wizardDraftError = useMemo(() => {
    try {
      validatePolicyDraft(wizardDraft);
      return null;
    } catch (err) {
      return err instanceof Error ? err.message : String(err);
    }
  }, [wizardDraft]);

  const connectWallet = useCallback(async () => {
    setWalletError(null);
    try {
      const { address, chainId } = await connectInjectedWallet();
      setWalletAddress(address);
      setWalletChainId(chainId);
    } catch (err) {
      setWalletAddress(null);
      setWalletError(shortErrorMessage(err, "Wallet connection failed."));
    }
  }, []);

  const createPolicyWizard = useCallback(async () => {
    setWizardAttempted(true);
    setWizardError(null);
    setWizardStatus(null);
    // Validate BEFORE any wallet prompt or transaction (Review Focus).
    let validated: ReturnType<typeof validatePolicyDraft>;
    try {
      validated = validatePolicyDraft(wizardDraft);
    } catch (err) {
      setWizardError(err instanceof Error ? err.message : String(err));
      return;
    }
    let depositWei = 0n;
    if (wDeposit.trim()) {
      try {
        depositWei = parseCapEther(wDeposit);
      } catch (err) {
        setWizardError(`depositEther: ${err instanceof Error ? err.message.replace(/^cap:\s*/, "") : String(err)}`);
        return;
      }
    }
    if (!isAddress(registry)) {
      setWizardError("Enter a valid PolicyRegistry address (Network settings (top bar)) before creating a policy.");
      return;
    }
    const provider = getInjectedProvider();
    if (!provider) {
      setWizardError("No injected wallet found. Install a wallet extension (e.g. MetaMask) or open this page in a wallet browser, then try again.");
      return;
    }
    if (!walletAddress) {
      setWizardError("Connect your wallet first.");
      return;
    }
    setWizardBusy(true);
    try {
      const chain = chainForRpc(rpc);
      const walletClient = createWalletClient({ account: walletAddress, chain, transport: custom(provider) });
      const expiryTimestamp = expiryTimestampFromDays(validated.expiryDays, Math.floor(Date.now() / 1000));
      setWizardStatus("Confirm the createPolicy transaction in your wallet…");
      const hash = await walletClient.writeContract({
        account: walletAddress,
        chain,
        address: registry,
        abi: policyRegistryWriteAbi,
        functionName: "createPolicy",
        args: [validated.agent, validated.maxPerTx, validated.maxPerDay, validated.targets, expiryTimestamp],
      });
      setWizardStatus(`createPolicy submitted (${short(hash)}) — waiting for confirmation…`);
      const receipt = await client.waitForTransactionReceipt({ hash });
      const created = parseEventLogs({ abi: policyRegistryWriteAbi, logs: receipt.logs, eventName: "PolicyCreated" })[0];
      if (receipt.status !== "success" || !created) {
        throw new Error("createPolicy transaction did not emit PolicyCreated (reverted or logs unreadable).");
      }
      const newId = created.args.policyId;
      let depositNote = "";
      if (depositWei > 0n) {
        try {
          setWizardStatus(`Policy #${newId.toString()} created. Confirm the deposit transaction in your wallet…`);
          const depHash = await walletClient.writeContract({
            account: walletAddress,
            chain,
            address: registry,
            abi: policyRegistryWriteAbi,
            functionName: "deposit",
            args: [newId],
            value: depositWei,
          });
          const depReceipt = await client.waitForTransactionReceipt({ hash: depHash });
          if (depReceipt.status !== "success") throw new Error("deposit transaction reverted");
          depositNote = ` Deposited ${formatEther(depositWei)} ETH.`;
        } catch (err) {
          // The policy exists either way — surface the deposit failure, don't lose the id.
          depositNote = ` (deposit failed: ${shortErrorMessage(err)})`;
        }
      }
      setWizardStatus(`Policy #${newId.toString()} created.${depositNote} Loading it below…`);
      await loadPolicy(newId);
      await loadNetworkHome();
    } catch (err) {
      setWizardError(shortErrorMessage(err));
    } finally {
      setWizardBusy(false);
    }
  }, [wizardDraft, wDeposit, registry, walletAddress, rpc, client, loadPolicy, loadNetworkHome]);

  const acceptExport = useCallback((data: unknown, source: string) => {
    if (!isReceiptExport(data)) {
      setReceiptsError("Not a v2 ReceiptExport (expected {version: 2, receipts: [...]}).");
      setReceiptExport(null);
      return;
    }
    setReceiptsError(null);
    setReceiptExport(data);
    setReceiptsSource(source);
    setVerifications({});
  }, []);

  const loadReceiptsFromUrl = useCallback(async () => {
    if (!receiptsUrl) return;
    try {
      const res = await fetch(receiptsUrl);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      acceptExport(await res.json(), receiptsUrl);
    } catch (err) {
      setReceiptsError(`Could not load receipts export: ${err instanceof Error ? err.message : String(err)}`);
    }
  }, [receiptsUrl, acceptExport]);

  const loadReceiptsFromFile = useCallback(
    async (file: File) => {
      try {
        acceptExport(JSON.parse(await file.text()), `file: ${file.name}`);
      } catch (err) {
        setReceiptsError(`Could not parse dropped file as JSON: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
    [acceptExport],
  );

  // Initial loads from env/query defaults.
  useEffect(() => {
    if (init.registry && init.policyId) void loadPolicy();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  useEffect(() => {
    if (init.anchor) void loadBatches();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  useEffect(() => {
    if (init.receiptsUrl) void loadReceiptsFromUrl();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const verifyEntry = useCallback((index: number, entry: ReceiptExportEntry) => {
    setVerifications((prev) => ({ ...prev, [index]: verifyReceiptLocal(entry) }));
  }, []);

  const verifyAll = useCallback(() => {
    if (!receiptExport) return;
    const next: Record<number, ReceiptVerification> = {};
    receiptExport.receipts.forEach((entry, i) => {
      next[i] = verifyReceiptLocal(entry);
    });
    setVerifications(next);
  }, [receiptExport]);

  const verifyZkProof = useCallback(async () => {
    setZkLoading(true);
    setZkResult(null);
    try {
      // Read-only eth_call against ZKComplianceVerifier.verifyProof — the
      // helper reports parse errors, onchain false, and RPC failures as
      // distinct statuses (see lib/zk.ts). No wallet, no transaction.
      setZkResult(await verifyZkProofOnchain({ client, verifierAddress: zkVerifier, proofText: zkProofText }));
    } finally {
      setZkLoading(false);
    }
  }, [client, zkVerifier, zkProofText]);

  const loadZkProofFromFile = useCallback(async (file: File) => {
    try {
      setZkProofText(await file.text());
      setZkResult(null);
    } catch (err) {
      setZkResult({
        status: "parse-error",
        reason: `Could not read dropped file: ${err instanceof Error ? err.message : String(err)}`,
      });
    }
  }, []);

  const lookupPortfolio = useCallback(async (addrOverride?: string) => {
    setLookupError(null);
    setLookupIds(null);
    if (!isAddress(registry)) { setLookupError("Enter a valid PolicyRegistry address first."); return; }
    const targetAddr = addrOverride ?? lookupAddr;
    if (!isAddress(targetAddr)) { setLookupError("Enter a valid owner or agent address."); return; }
    setLookupLoading(true);
    try {
      const [byOwner, byAgent] = await Promise.all([
        client.readContract({ address: registry as Address, abi: portfolioReadAbi, functionName: "getPolicyIdsByOwner", args: [targetAddr as Address] }),
        client.readContract({ address: registry as Address, abi: portfolioReadAbi, functionName: "getPolicyIdsByAgent", args: [targetAddr as Address] }),
      ]);
      setLookupIds([...new Set([...byOwner, ...byAgent])].sort((a, b) => (a < b ? -1 : 1)));
    } catch (err) {
      setLookupError(`Portfolio lookup failed: ${err instanceof Error ? err.message.split("\n")[0] : String(err)}`);
    } finally { setLookupLoading(false); }
  }, [client, registry, lookupAddr]);

  const submitHeroSearch = useCallback(async () => {
    const v = heroQuery.trim();
    if (!v) return;
    if (/^\d+$/.test(v)) {
      setPolicyId(v);
      await loadPolicy(BigInt(v));
    } else if (isAddress(v)) {
      setLookupAddr(v);
      await lookupPortfolio(v);
    } else {
      setLookupError("Search by policy number (e.g. 1) or a full 0x address.");
    }
    document.getElementById("overview")?.scrollIntoView({ behavior: "smooth", block: "start" });
  }, [heroQuery, loadPolicy, lookupPortfolio]);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      if (!modules?.length || !policy) { if (!cancelled) setModuleViews(null); return; }
      let pid: bigint;
      try { pid = BigInt(policyId || "0"); } catch { return; }
      const views: ModuleCard[] = [];
      for (const m of modules) {
        try {
          const cfg = await client.readContract({ address: m, abi: moduleReadAbi, functionName: "getTokenSpendPolicy", args: [pid] }) as unknown as { token: Address; decimals: number; maxSpendPerTx: bigint; maxSpendPerDay: bigint; configured: boolean };
          if (!cfg.configured) throw new Error("not erc20 module");
          let spent: bigint | null = null;
          try { spent = await client.readContract({ address: m, abi: moduleReadAbi, functionName: "spentInCurrentWindow", args: [pid] }); } catch { /* optional */ }
          views.push({ address: m, kind: "erc20", title: "ERC-20 spend guard", rows: [["Token", short(cfg.token)], ["Decimals", String(cfg.decimals)], ["Per-tx cap", cfg.maxSpendPerTx.toString()], ["Per-day cap", cfg.maxSpendPerDay.toString()], ["Spent (window)", spent?.toString() ?? "—"]] });
          continue;
        } catch { /* try swap guard */ }
        try {
          const cfg = await client.readContract({ address: m, abi: moduleReadAbi, functionName: "getSwapPolicy", args: [pid] }) as unknown as { router: Address; tokenIn: Address; maxInPerTx: bigint; maxInPerDay: bigint; outputAllowlistEnabled: boolean; configured: boolean };
          if (!cfg.configured) throw new Error("not swap module");
          let spent: bigint | null = null;
          try { spent = await client.readContract({ address: m, abi: moduleReadAbi, functionName: "spentInCurrentWindow", args: [pid] }); } catch { /* optional */ }
          views.push({ address: m, kind: "swap", title: "Swap guard", rows: [["Router", short(cfg.router)], ["Input token", short(cfg.tokenIn)], ["Per-tx input cap", cfg.maxInPerTx.toString()], ["Per-day input cap", cfg.maxInPerDay.toString()], ["Output allowlist", cfg.outputAllowlistEnabled ? "enabled" : "any"], ["Spent (window)", spent?.toString() ?? "—"]] });
        } catch {
          views.push({ address: m, kind: "unknown", title: "Module", rows: [["Address", m]] });
        }
      }
      if (!cancelled) setModuleViews(views);
    })();
    return () => { cancelled = true; };
  }, [modules, policy, policyId, client]);

  useEffect(() => {
    let cancelled = false;
    const tick = async () => {
      try {
        const [cid, blk] = await Promise.all([client.getChainId(), client.getBlockNumber()]);
        if (!cancelled) setNetStatus({ chainId: Number(cid), block: blk, ok: true });
      } catch { if (!cancelled) setNetStatus({ chainId: 0, block: 0n, ok: false }); }
    };
    void tick();
    const t = setInterval(() => void tick(), 12000);
    return () => { cancelled = true; clearInterval(t); };
  }, [client]);

  const fleetIds = useMemo(
    () =>
      mergePolicyIds(
        lookupIds ?? [],
        policy ? [policyId] : [],
        policyIdsFromReceipts(receiptExport?.receipts),
      ),
    [lookupIds, policy, policyId, receiptExport],
  );
  const fleetCap = useMemo(() => capFleetIds(fleetIds), [fleetIds]);

  const loadFleet = useCallback(async () => {
    setFleetError(null);
    if (!isAddress(registry)) { setFleetRows([]); return; }
    const { ids } = capFleetIds(fleetIds);
    if (ids.length === 0) { setFleetRows([]); return; }
    setFleetLoading(true);
    try {
      const rows = await Promise.all(
        ids.map(async (idStr) => {
          const id = BigInt(idStr);
          const [pp, spent, rem, bal] = await Promise.allSettled([
            client.readContract({ address: registry, abi: policyRegistryReadAbi, functionName: "getPolicy", args: [id] }),
            client.readContract({ address: registry, abi: policyRegistryReadAbi, functionName: "spentInCurrentWindow", args: [id] }),
            client.readContract({ address: registry, abi: policyRegistryReadAbi, functionName: "remainingDailyAllowance", args: [id] }),
            client.readContract({ address: registry, abi: policyRegistryReadAbi, functionName: "policyBalance", args: [id] }),
          ]);
          return {
            policyId: idStr,
            policy: pp.status === "fulfilled" ? (pp.value as PolicyView) : null,
            spent: spent.status === "fulfilled" ? spent.value : null,
            remaining: rem.status === "fulfilled" ? rem.value : null,
            balance: bal.status === "fulfilled" ? bal.value : null,
          };
        }),
      );
      setFleetRows(rows);
    } catch (err) {
      setFleetError(`Fleet read failed: ${err instanceof Error ? err.message.split("\n")[0] : String(err)}`);
    } finally { setFleetLoading(false); }
  }, [client, registry, fleetIds]);

  const fleetKey = `${registry}|${fleetCap.ids.join(",")}`;
  useEffect(() => {
    if (fleetCap.ids.length > 0 && isAddress(registry)) void loadFleet();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fleetKey]);

  const downloadGovernanceReport = useCallback(() => {
    if (!policy || !receiptExport || !policyId) return;
    const markdown = generateGovernanceReport({
      policyId,
      policy,
      owner: policy.owner,
      agent: policy.agent,
      registry: registry as Address,
      ...(isAddress(anchor) ? { anchor: anchor as Address } : {}),
      receipts: receiptExport.receipts,
      generatedAt: Math.floor(Date.now() / 1000),
    });
    const blob = new Blob([markdown], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `horkos-report-policy-${policyId}.md`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }, [policy, receiptExport, policyId, registry, anchor]);

  const score = useMemo(
    () => (receiptExport ? computeAgentScoreLocal(receiptExport.receipts) : null),
    [receiptExport],
  );

  const filteredReceipts = useMemo(() => {
    if (!receiptExport) return [];
    const q = receiptQuery.trim().toLowerCase();
    const tk = tokenFilter.trim().toLowerCase();
    return receiptExport.receipts
      .map((entry, index) => ({ entry, index }))
      .filter(({ entry }) => {
        const r = entry.receipt;
        if (statusFilter !== "all" && entry.status !== statusFilter) return false;
        if (tk && ![r.tokenIn, r.tokenOut, r.targetContract].some((a) => a.toLowerCase().includes(tk))) return false;
        if (q && ![r.executedTxHash, r.nonce, r.policyId, r.intentHash].some((v) => v.toLowerCase().includes(q))) return false;
        return true;
      });
  }, [receiptExport, receiptQuery, statusFilter, tokenFilter]);
  const activity = useMemo(() => (receiptExport ? activityByDay(receiptExport.receipts) : []), [receiptExport]);
  const maxActivity = activity.length ? Math.max(...activity.map((d) => d.count)) : 1;
  const selectedEntry = selectedIdx != null && receiptExport ? receiptExport.receipts[selectedIdx] : null;
  const nowSec = Math.floor(Date.now() / 1000);
  const policyExpired = !!policy && !policy.revoked && nowSec > Number(policy.expiryTimestamp);
  const pctUsed = policy && spentWindow != null && policy.maxSpendPerDay > 0n
    ? Math.min(100, Number((spentWindow * 10000n) / policy.maxSpendPerDay) / 100) : 0;
  const expiryInSec = policy ? Number(policy.expiryTimestamp) - nowSec : 0;
  const expiryLabel = !policy ? "—" : policyExpired ? "ended" : expiryInSec >= 86400 ? `in ${Math.floor(expiryInSec / 86400)}d` : expiryInSec >= 3600 ? `in ${Math.floor(expiryInSec / 3600)}h` : "ending soon";

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <a className="brand" href="#top">
          <ApertureMark />
          <span>
            <span className="wordmark">horkos</span>
            <span className="brand-sub" style={{ display: "block" }}>verifiable agent intents</span>
          </span>
        </a>
        <nav className="side-nav">
          {([["overview", "Overview"], ["receipts", "Receipts"], ["batches", "Batches"], ["zk", "Verify ZK"], ["how", "How it works"]] as const).map(([v, label]) => (
            <button key={v} type="button" className={view === v ? "side-link active" : "side-link"} onClick={() => { setView(v); window.scrollTo({ top: 0 }); }}>
              {label}
            </button>
          ))}
        </nav>
        <div className="side-status">
          <span className={`dot${netStatus?.ok ? "" : " down"}`} />
          {netStatus == null ? "Connecting…" : netStatus.ok ? `${chainName(netStatus.chainId)} · block ${netStatus.block.toString()}` : "RPC unreachable"}
          <span style={{ display: "block" }}>Verify locally · No wallet needed</span>
        </div>
      </aside>
      <main className="shell content">
      <header className="topbar">
        <span className="topbar-title">Public agent account</span>
        <span className="topbar-right">
          <span className="topbar-net mono">{netStatus?.ok ? `${chainName(netStatus.chainId)} · block ${netStatus.block.toString()}` : "—"}</span>
          <button type="button" className="secondary" onClick={() => setShowSettings((v) => !v)}>
            {showSettings ? "Hide settings" : "Network settings"}
          </button>
        </span>
      </header>

      {view === "overview" && (<>
      <section className="hero" id="top">
        <div>
          <p className="hero-kicker">The verifiable intent layer for AI agents</p>
          <h1 className="hero-title">Every agent action, on the record.</h1>
          <p className="hero-sub">
            Owners set immutable spending rules. Agents act inside them with scoped keys —
            never your master key. Every execution becomes an anchored receipt, and when it
            matters, a zero-knowledge proof. Verify any of it here — everything recomputes
            in your browser. No wallet connection.
          </p>
          <div className="hero-cta">
            <a className="btn-gold" href="#overview">Inspect an agent</a>
            <a className="btn-ghost" href="#verify-zk">Verify a ZK proof</a>
          </div>
          <form
            className="hero-search"
            onSubmit={(e) => { e.preventDefault(); void submitHeroSearch(); }}
          >
            <input
              value={heroQuery}
              onChange={(e) => setHeroQuery(e.target.value)}
              placeholder="Search by agent address, owner, or policy #"
              spellCheck={false}
              aria-label="Search by agent address, owner, or policy number"
            />
            <Button type="submit" variant="secondary">Search</Button>
          </form>
        </div>
        <div className="proof-sample" aria-hidden="true">
          <div className="proof-sample-head">
            <span className="proof-sample-title">Proof of compliance</span>
            <span className="badge ok">Verified</span>
          </div>
          <div className="proof-row"><span className="k">Receipt</span><span className="mono">receipt #1 · anchored</span></div>
          <div className="proof-row"><span className="k">Intent</span><span className="mono">0x7f3a…c21e</span></div>
          <div className="proof-row"><span className="k">Daily cap</span><span>100 USDC</span></div>
          <div className="proof-row"><span className="k">Amount</span><span>60 USDC</span></div>
          <div className="proof-row"><span className="k">Spend state</span><span className="mono">0 → 60</span></div>
          <div className="proof-row"><span className="k">Nullifier</span><span className="mono">0x9be4…77aa</span></div>
          <p className="proof-caption">Example proof. Real proofs are checked against the live verifier below — replays and understated spend cannot pass.</p>
        </div>
      </section>
      </>)}

      {view === "overview" && (<>
      <section aria-label="Create policy">
        <div className="wizard-head">
          <h2>Create policy</h2>
          <button type="button" className="secondary" onClick={() => setWizardOpen((o) => !o)} aria-expanded={wizardOpen}>
            {wizardOpen ? "Hide" : "Show"}
          </button>
        </div>
        <p className="hint">
          Create an agent spending policy with your wallet. Uses the PolicyRegistry and RPC
          from Network settings (top bar). Limits are immutable once created — check them
          carefully before you confirm.
        </p>
        {wizardOpen && (
          <>
            {!hasInjectedWallet ? (
              <p className="hint">
                <span className="badge warn">No wallet detected</span> Install a wallet extension
                (e.g. MetaMask) or open this page in a wallet browser, then reload — browsing,
                verification, and stats below keep working without one.
              </p>
            ) : (
              <div className="row-actions">
                <Button type="button" onClick={() => void connectWallet()} disabled={wizardBusy}>
                  {walletAddress ? `Connected ${short(walletAddress)}` : "Connect wallet"}
                </Button>
                {walletAddress && (
                  <span className="hint">
                    {walletChainId != null ? `chain ${walletChainId}` : "connected"}
                    {walletChainId != null && walletChainId !== chainForRpc(rpc).id
                      ? ` (RPC below targets ${chainForRpc(rpc).name} #${chainForRpc(rpc).id} — your wallet may prompt to switch)`
                      : ""}
                  </span>
                )}
              </div>
            )}
            {walletError && <p className="error">{walletError}</p>}
                        <div className="preset-row" role="group" aria-label="Spending presets">
              <span className="preset-label">Start from a preset:</span>
              <button type="button" className="secondary" onClick={() => { setWPerTx("0.01"); setWPerDay("0.05"); }}>Cautious · 0.05/day</button>
              <button type="button" className="secondary" onClick={() => { setWPerTx("0.1"); setWPerDay("0.5"); }}>Balanced · 0.5/day</button>
              <button type="button" className="secondary" onClick={() => { setWPerTx("1"); setWPerDay("5"); }}>Generous · 5/day</button>
            </div>
            <div className="inputs">
              <label>
                Agent address (session key)
                <input value={wAgent} onChange={(e) => setWAgent(e.target.value)} placeholder="0x…" spellCheck={false} />
              </label>
              <label>
                Max per tx (ETH)
                <input value={wPerTx} onChange={(e) => setWPerTx(e.target.value)} placeholder="0.1" inputMode="decimal" spellCheck={false} />
              </label>
              <label>
                Max per day (ETH)
                <input value={wPerDay} onChange={(e) => setWPerDay(e.target.value)} placeholder="0.5" inputMode="decimal" spellCheck={false} />
              </label>
              <label>
                Expiry (days, 1–3650)
                <input value={wExpiryDays} onChange={(e) => setWExpiryDays(e.target.value)} placeholder="30" inputMode="numeric" spellCheck={false} />
              </label>
              <label>
                Optional deposit (ETH)
                <input value={wDeposit} onChange={(e) => setWDeposit(e.target.value)} placeholder="Optional — leave empty for none" inputMode="decimal" spellCheck={false} />
              </label>
            </div>
            <label>
              Allowed targets (one address per line, or comma-separated)
              <textarea
                className="targets-input"
                value={wTargets}
                onChange={(e) => setWTargets(e.target.value)}
                placeholder={"0x…\n0x…"}
                spellCheck={false}
              />
            </label>
            {(wizardAttempted || wAgent.trim() || wTargets.trim()) && wizardDraftError && (
              <p className="error">{wizardDraftError}</p>
            )}
            <div className="row-actions">
              <Button type="button" onClick={() => void createPolicyWizard()} disabled={wizardBusy || !walletAddress || wizardDraftError != null}>
                {wizardBusy ? "Working…" : "Create policy"}
              </Button>
              {!walletAddress && <span className="hint">Connect a wallet to enable creation.</span>}
              {walletAddress && wizardDraftError != null && <span className="hint">Fix the highlighted field above to enable creation.</span>}
            </div>
            {wizardError && <p className="error">{wizardError}</p>}
            {wizardStatus && <p aria-live="polite">{wizardStatus}</p>}
          </>
        )}
      </section>

      <section aria-label="Network">
        <h2>Network</h2>
        <p className="hint">Protocol totals read from chain — each stat loads independently and shows “—” when unreadable.</p>
        <div className="stat-strip">
          <div className="stat">
            <span className="stat-value">{netPolicyCount != null ? netPolicyCount.toString() : "—"}</span>
            <span className="stat-label">Policies total</span>
          </div>
          <div className="stat">
            <span className="stat-value">{netBatchCount != null ? netBatchCount.toString() : "—"}</span>
            <span className="stat-label">Batches anchored</span>
          </div>
          <div className="stat">
            <span className="stat-value">{netTotalAnchored != null ? netTotalAnchored.toString() : "—"}</span>
            <span className="stat-label">Receipts anchored</span>
          </div>
        </div>
        <div className="row-actions">
          <button type="button" className="secondary" onClick={() => void loadNetworkHome()}>Refresh network stats</button>
        </div>
        {netPolicyCount != null && netPolicyCount > 0n ? (
          <>
            <p className="hint">Latest policies — click to load:</p>
            <div className="chip-row">
              {latestPolicyIds(netPolicyCount, 10).map((id) => (
                <button key={id.toString()} type="button" className="secondary net-chip" onClick={() => void loadPolicy(id)}>
                  #{id.toString()}
                </button>
              ))}
            </div>
          </>
        ) : netPolicyCount === 0n ? (
          <p className="hint">No policies created yet.</p>
        ) : (
          <p className="hint">Latest policies unavailable — set the registry address below and check the RPC URL.</p>
        )}
      </section>

      </>)}

      <section aria-label="Connection inputs" id="console" className={showSettings ? "" : "settings-closed"}>
        <div className="inputs">
          <label>
            PolicyRegistry address
            <Input value={registry} onChange={(e) => setRegistry(e.target.value)} placeholder="0x…" spellCheck={false} />
          </label>
          <label>
            ComplianceAnchor address
            <Input value={anchor} onChange={(e) => setAnchor(e.target.value)} placeholder="0x…" spellCheck={false} />
          </label>
          <label>
            Policy ID
            <Input value={policyId} onChange={(e) => setPolicyId(e.target.value)} placeholder="0" inputMode="numeric" spellCheck={false} />
          </label>
          <label>
            RPC URL
            <Input value={rpc} onChange={(e) => setRpc(e.target.value)} spellCheck={false} />
          </label>
          <label>
            Receipts export URL
            <input
              value={receiptsUrl}
              onChange={(e) => setReceiptsUrl(e.target.value)}
              placeholder="https://…/receipts-export.json"
              spellCheck={false}
            />
          </label>
        </div>
        <div className="row-actions">
          <Button type="button" onClick={() => void loadPolicy()} disabled={policyLoading}>
            Load policy
          </Button>
          <button type="button" className="secondary" onClick={() => void loadBatches()}>
            Load batches
          </button>
          <button type="button" className="secondary" onClick={() => void loadReceiptsFromUrl()} disabled={!receiptsUrl}>
            Load receipts from URL
          </button>
        </div>
        <p className="hint">
          Query params (?registry=&amp;anchor=&amp;policyId=&amp;rpc=&amp;receipts=&amp;zkVerifier=) and VITE_* env vars
          provide the same defaults. RPC reads are view calls only.
        </p>
      </section>

      {view === "overview" && (<>
      <section aria-label="Overview" id="overview">
        <h2>Overview</h2>
        <div className="lookup-row">
          <label>
            Find policies by owner or agent address
            <Input value={lookupAddr} onChange={(e) => setLookupAddr(e.target.value)} placeholder="0x…" spellCheck={false} />
          </label>
          <button type="button" className="secondary" onClick={() => void lookupPortfolio()} disabled={lookupLoading}>
            {lookupLoading ? "Searching…" : "Find policies"}
          </button>
        </div>
        {lookupError && <p className="error">{lookupError}</p>}
        {lookupIds && (
          lookupIds.length === 0 ? (
            <p className="hint">No policies found for that address.</p>
          ) : (
            <div className="id-chips">
              {lookupIds.map((id) => (
                <button key={id.toString()} type="button" className="secondary" onClick={() => void loadPolicy(id)}>
                  Policy #{id.toString()}
                </button>
              ))}
            </div>
          )
        )}

        {policyLoading && !policy && (
          <>
            <Skeleton className="h-3.5 w-full" />
            <Skeleton className="h-3.5 w-[70%]" />
            <Skeleton className="h-3.5 w-[45%]" />
          </>
        )}
        {!policy && !policyLoading && (
          <p className="hint">Look up an agent to see its verdict — allowance left, balance, and expiry at a glance.</p>
        )}
        {policy && (
          <>
            <div className="verdict-top">
              <div>
                <div className="remaining-big">{remaining != null ? <>{formatEther(remaining)} <span style={{ fontSize: 18 }}>ETH</span></> : "—"}</div>
                <div className="remaining-label">
                  remaining today · {pctUsed.toFixed(pctUsed >= 10 ? 0 : 1)}% of the daily cap used
                </div>
              </div>
              <Badge variant={policy.revoked ? "destructive" : policyExpired ? "secondary" : "default"}>
                {policy.revoked ? "revoked" : policyExpired ? "expired" : "active"}
              </Badge>
            </div>
            <div className={`gauge${pctUsed >= 85 ? " hot" : ""}`}>
              <div style={{ width: `${pctUsed}%` }} />
            </div>
            <div className="gauge-labels">
              <span>0</span>
              <span>cap {policy.maxSpendPerDay.toString()} wei</span>
            </div>
            <div className="gauge-labels">
              <span>{spentWindow?.toString() ?? "—"} wei spent</span>
              <span>cap {policy.maxSpendPerDay.toString()} wei</span>
            </div>
            <div className="verdict-meta">
              <span>Registry balance <b>{policyBalance != null ? `${formatEther(policyBalance)} ETH` : "—"}</b></span>
              <span>Expires <b>{expiryLabel}</b></span>
              <span>Owner <b className="mono">{short(policy.owner)}</b></span>
              <span>Agent <b className="mono">{short(policy.agent)}</b></span>
            </div>
          </>
        )}
      </section>

      <section aria-label="Policy" id="policy">
        <h2>Policy</h2>
        <p className="hint">Live state read from the PolicyRegistry contract.</p>
        {policyError && <p className="error">{policyError}</p>}
        {!policy && !policyError && <p className="hint">Enter a registry and policy ID above, then choose Load policy to inspect it here.</p>}
        {policy && (
          <dl className="kv">
            <div><dt>Owner</dt><dd className="mono">{policy.owner}</dd></div>
            <div><dt>Agent (session key)</dt><dd className="mono">{policy.agent}</dd></div>
            <div><dt>Max spend per tx</dt><dd>{policy.maxSpendPerTx.toString()} wei ({formatEther(policy.maxSpendPerTx)} ETH)</dd></div>
            <div><dt>Max spend per day</dt><dd>{policy.maxSpendPerDay.toString()} wei ({formatEther(policy.maxSpendPerDay)} ETH)</dd></div>
            <div><dt>Expiry</dt><dd>{fmtTs(policy.expiryTimestamp)}</dd></div>
            <div><dt>Revoked</dt><dd>{policy.revoked ? <span className="badge bad">revoked</span> : <span className="badge ok">active</span>}</dd></div>
            <div><dt>Spent in current window</dt><dd>{spentWindow?.toString() ?? policy.spentInWindow.toString()} wei</dd></div>
            <div><dt>Remaining daily allowance</dt><dd>{remaining?.toString() ?? "—"} wei</dd></div>
            <div><dt>Policy balance (registry)</dt><dd>{policyBalance?.toString() ?? "—"} wei ({policyBalance != null ? `${formatEther(policyBalance)} ETH` : "—"})</dd></div>
            <div><dt>Window start</dt><dd>{fmtTs(policy.windowStart)}</dd></div>
            <div>
              <dt>Attached modules</dt>
              <dd>{modules == null ? "not readable" : modules.length === 0 ? "none" : modules.map((m) => <span key={m} className="mono">{m}<br /></span>)}</dd>
            </div>
          </dl>
        )}
      </section>

      <section aria-label="Fleet">
        <h2>Fleet</h2>
        <p className="hint">
          Every policy found from your lookup, the loaded policy, and the receipts export —
          each row re-read live from the registry, so health flags come from onchain reads,
          never from the receipts file. Click a row to load that policy.
          {fleetCap.total > 0 && ` Found ${fleetCap.total} polic${fleetCap.total === 1 ? "y" : "ies"}.`}
          {fleetCap.truncated && ` Showing first ${fleetCap.ids.length} (reads capped).`}
        </p>
        {fleetError && <p className="error">{fleetError}</p>}
        {fleetCap.total === 0 && !fleetLoading && (
          <p className="hint">Look up an owner or agent above — or load a policy or receipts export — to build the fleet.</p>
        )}
        {fleetLoading && <p className="hint">Reading fleet policies…</p>}
        <div className="row-actions">
          <button type="button" className="secondary" onClick={() => void loadFleet()} disabled={fleetLoading || fleetCap.ids.length === 0}>
            Refresh fleet
          </button>
          <button type="button" onClick={downloadGovernanceReport} disabled={!policy || !receiptExport}>
            Download governance report
          </button>
        </div>
        {fleetRows.length > 0 && (
          <table>
            <thead>
              <tr><th>Policy</th><th>Status</th><th>Allowance (spent / cap)</th><th>Balance</th></tr>
            </thead>
            <tbody>
              {fleetRows.map((row) => {
                const spent = row.spent ?? row.policy?.spentInWindow ?? null;
                const cap = row.policy?.maxSpendPerDay ?? null;
                const nearCap = spent != null && cap != null && isNearCap(spent, cap);
                const pct = spent != null && cap != null ? allowancePercent(spent, cap) : null;
                const status = row.policy ? policyStatus(row.policy) : null;
                return (
                  <tr key={row.policyId} className="fleet-row" onClick={() => void loadPolicy(BigInt(row.policyId))}>
                    <td>
                      <button type="button" className="secondary" onClick={(e) => { e.stopPropagation(); void loadPolicy(BigInt(row.policyId)); }}>
                        Policy #{row.policyId}
                      </button>
                    </td>
                    <td>
                      {status === "revoked" && <span className="badge bad">revoked</span>}
                      {status === "expired" && <span className="badge warn">expired</span>}
                      {status === "active" && <span className="badge ok">active</span>}
                      {!status && <span className="badge warn">unavailable</span>}
                    </td>
                    <td>
                      {spent != null && cap != null ? (
                        <>
                          <span className="mono">{spent.toString()} / {cap.toString()} wei</span>
                          {pct != null && <span className="hint"> ({pct}%)</span>}
                          {nearCap && <span className="badge warn"> near cap</span>}
                        </>
                      ) : "—"}
                      {row.remaining != null && <div className="hint">remaining {row.remaining.toString()} wei</div>}
                    </td>
                    <td className="mono">{row.balance != null ? `${row.balance.toString()} wei` : "—"}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </section>

      <section aria-label="Modules">
        <h2>Modules</h2>
        <p className="hint">Policy modules attached onchain — each can only tighten this policy, never loosen it.</p>
        {!policy && <p className="hint">Look up an agent to see its attached modules.</p>}
        {policy && modules == null && <p className="hint">Module list is not readable from this registry.</p>}
        {moduleViews && moduleViews.length === 0 && <p className="hint">No modules attached — core registry policy only.</p>}
        {moduleViews && moduleViews.length > 0 && (
          <div className="module-grid">
            {moduleViews.map((mv) => (
              <div className="module-card" key={mv.address}>
                <h3>{mv.title}</h3>
                <div className="addr mono">{mv.address}</div>
                <dl className="kv">
                  {mv.rows.map(([k, v]) => (
                    <div key={k}><dt>{k}</dt><dd className="mono">{v}</dd></div>
                  ))}
                </dl>
              </div>
            ))}
          </div>
        )}
      </section>

      <section aria-label="Score">
        <h2>Score</h2>
        <p className="hint">
          Recomputed locally from the loaded receipts (orphaned entries excluded): up to 50 pts
          volume (5/valid receipt), 30 pts diversity (10/distinct target), 20 pts value moved;
          any invalid receipt caps the score at 49.
        </p>
        {!score ? (
          <p className="hint">Load a receipts export to compute the score here.</p>
        ) : (
          <>
            <div>
              <span className="score-big">{score.score}</span> / 100
              {score.cappedAt49 && <span className="badge warn"> capped at 49 — invalid receipt present</span>}
            </div>
            <div className="bar-row"><span>Volume</span><div className="bar"><div style={{ width: `${(score.volumePoints / 50) * 100}%` }} /></div><span>{score.volumePoints} / 50</span></div>
            <div className="bar-row"><span>Diversity</span><div className="bar"><div style={{ width: `${(score.diversityPoints / 30) * 100}%` }} /></div><span>{score.diversityPoints} / 30</span></div>
            <div className="bar-row"><span>Value moved</span><div className="bar"><div style={{ width: `${(score.valuePoints / 20) * 100}%` }} /></div><span>{score.valuePoints} / 20</span></div>
            <p className="hint">
              Valid receipts: {score.validCount} · Invalid: {score.invalidCount} · Distinct targets:{" "}
              {score.distinctTargets} · Total valid value: {score.totalValueWei} wei ({formatEther(BigInt(score.totalValueWei))} ETH)
            </p>
          </>
        )}
      </section>

      </>)}
      {view === "receipts" && (<>
      <section aria-label="Receipts" id="receipts">
        <h2>Receipts</h2>
        <p className="hint">
          Loaded from a URL or a dropped export file — treated as untrusted. “Verify inclusion”
          rebuilds each leaf hash from the receipt fields locally and folds it through the proof
          to the batch root (sorted-pair keccak, as in ComplianceAnchor.verifyInclusion).
        </p>
        <div
          className={dragging ? "dropzone dragging" : "dropzone"}
          onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragging(false);
            const f = e.dataTransfer.files[0];
            if (f) void loadReceiptsFromFile(f);
          }}
        >
          Drop a <code>receipts-export.json</code> file here, or{" "}
          <label style={{ display: "inline" }}>
            <input
              type="file"
              accept="application/json,.json"
              style={{ display: "none" }}
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) void loadReceiptsFromFile(f);
                e.target.value = "";
              }}
            />
            <button type="button" className="secondary">choose a file</button>
          </label>
        </div>
        {receiptsError && <p className="error">{receiptsError}</p>}
        {receiptExport && (
          <>
            <p className="hint">
              Source: <span className="mono">{receiptsSource}</span> · {receiptExport.receipts.length} receipt(s) ·
              version {receiptExport.version}
            </p>
            <div className="row-actions">
              <button type="button" onClick={verifyAll}>Verify all inclusions</button>
            </div>
            {activity.length > 0 && (
              <svg className="activity-chart" viewBox={`0 0 ${activity.length * 26} 112`} role="img" aria-label="Receipts per day">
                {activity.map((d, i) => {
                  const h = Math.max(3, Math.round((d.count / maxActivity) * 72));
                  return (
                    <g key={d.day}>
                      <rect x={i * 26 + 3} y={92 - h} width={20} height={h} rx={3}>
                        <title>{`${d.day}: ${d.count} receipt(s)`}</title>
                      </rect>
                      <text x={i * 26 + 13} y={108} textAnchor="middle">{d.day.slice(5)}</text>
                    </g>
                  );
                })}
              </svg>
            )}
            <div className="filters">
              <label>
                Search tx, nonce, or intent hash
                <input value={receiptQuery} onChange={(e) => setReceiptQuery(e.target.value)} placeholder="0x… or nonce" spellCheck={false} />
              </label>
              <label>
                Status
                <Select value={statusFilter} onValueChange={setStatusFilter}>
                  <SelectTrigger aria-label="Status">
                    <SelectValue placeholder="All statuses" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All statuses</SelectItem>
                    <SelectItem value="anchored">Anchored</SelectItem>
                    <SelectItem value="anchoring">Anchoring</SelectItem>
                    <SelectItem value="pending">Pending</SelectItem>
                    <SelectItem value="orphaned">Orphaned</SelectItem>
                  </SelectContent>
                </Select>
              </label>
              <label>
                Token or target
                <input value={tokenFilter} onChange={(e) => setTokenFilter(e.target.value)} placeholder="0x…" spellCheck={false} />
              </label>
            </div>
            <p className="hint">{filteredReceipts.length} of {receiptExport.receipts.length} receipt(s) shown</p>
            {filteredReceipts.length === 0 ? (
              <p className="hint">No receipts match these filters.</p>
            ) : (
              <div className="receipt-list">
                {filteredReceipts.map(({ entry, index: i }) => {
                  const r = entry.receipt;
                  const v = verifications[i];
                  return (
                    <div className="receipt-row" key={`${r.executedTxHash}-${r.nonce}-${i}`} onClick={() => setSelectedIdx(i)}>
                      <div className="receipt-main">
                        <div className="human-action">{humanAction(r)}</div>
                        <div className="receipt-sub mono">
                          {short(r.executedTxHash)} · nonce {r.nonce} · policy {r.policyId} · {short(r.targetContract)}
                        </div>
                      </div>
                      <div className="receipt-side">
                        <span className={`badge ${entry.status === "anchored" ? "ok" : entry.status === "orphaned" ? "bad" : "warn"}`}>{entry.status}</span>
                        {r.valid ? <span className="badge ok">valid</span> : <span className="badge bad">invalid</span>}
                        {v && (v.ok ? <span className="badge ok">✓ verified</span> : <span className="badge bad">✗ failed</span>)}
                        <span className="hint" aria-hidden="true">›</span>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </>
        )}
      </section>

      </>)}
      {view === "zk" && (<>
      <section aria-label="ZK Proofs" id="verify-zk">
        <h2>ZK Proofs</h2>
        <p className="hint">
          Verify a Phase-4 ZK proof of compliance entirely read-only: the proof JSON is parsed and
          validated locally, then checked with a view <code>eth_call</code> against{" "}
          <code>ZKComplianceVerifier.verifyProof</code>. No wallet, no transaction, no proving in the
          browser. Per spec D6, <code>nowTs</code> is the prover-asserted execution-time signal
          (cross-checkable against the execution receipt&rsquo;s block timestamp) — attestation is
          post-execution, so a stale-looking <code>nowTs</code> is shown, not used as a freshness gate here.
        </p>
        {(zkAdvanced || zkProofText.trim()) && (<>
        <div className="inputs">
          <label>
            ZKComplianceVerifier address
            <input value={zkVerifier} onChange={(e) => { setZkVerifier(e.target.value); setZkResult(null); }} placeholder="0x… (?zkVerifier= / VITE_ZK_VERIFIER)" spellCheck={false} />
          </label>
        </div>
        <label>
          Proof JSON
          <textarea
            className="proof-input"
            value={zkProofText}
            onChange={(e) => { setZkProofText(e.target.value); setZkResult(null); }}
            placeholder={'{"policyId":"1","asset":"0x…","nonce":"1","policyCommitment":"0x…","allowlistRoot":"0x…","intentHash":"0x…","nullifier":"0x…","spendStateBefore":"0x…","spendStateAfter":"0x…","nowTs":"…","proof":{"a":["…","…"],"b":[["…","…"],["…","…"]],"c":["…","…"]}}'}
            spellCheck={false}
          />
        </label>
        <div
          className={zkDragging ? "dropzone dragging" : "dropzone"}
          onDragOver={(e) => { e.preventDefault(); setZkDragging(true); }}
          onDragLeave={() => setZkDragging(false)}
          onDrop={(e) => {
            e.preventDefault();
            setZkDragging(false);
            const f = e.dataTransfer.files[0];
            if (f) void loadZkProofFromFile(f);
          }}
        >
          Drop a proof JSON file here, or{" "}
          <label style={{ display: "inline" }}>
            <input
              type="file"
              accept="application/json,.json"
              style={{ display: "none" }}
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) void loadZkProofFromFile(f);
                e.target.value = "";
              }}
            />
            <button type="button" className="secondary">choose a file</button>
          </label>
        </div>
        </>)}
        <div className="row-actions">
          <button type="button" className="secondary" onClick={() => setZkAdvanced((v) => !v)} aria-expanded={zkAdvanced}>
            {zkAdvanced ? "Hide proof entry" : "Enter proof JSON"}
          </button>
          <Button type="button" onClick={() => void verifyZkProof()} disabled={zkLoading || !zkProofText.trim()}>
            {zkLoading ? "Verifying…" : "Verify ZK proof"}
          </Button>
        </div>
        {zkResult && (
          <div className="zk-result" aria-live="polite">
            {zkResult.status === "valid" && (
              <p><span className="badge ok">✓ Valid</span> <span className="hint">ZKComplianceVerifier.verifyProof returned true.</span></p>
            )}
            {zkResult.status === "invalid" && (
              <p><span className="badge bad">✗ Invalid</span> <span className="hint">{zkResult.reason}</span></p>
            )}
            {zkResult.status === "parse-error" && (
              <p><span className="badge bad">✗ Invalid proof JSON</span> <span className="hint">{zkResult.reason} (rejected locally — nothing was sent onchain.)</span></p>
            )}
            {zkResult.status === "rpc-error" && (
              <p><span className="badge warn">⚠ RPC error</span> <span className="hint">{zkResult.reason}</span></p>
            )}
            {zkResult.status === "unconfigured" && (
              <p><span className="badge warn">⚠ Verifier not configured</span> <span className="hint">{zkResult.reason}</span></p>
            )}
            {zkResult.status !== "parse-error" && zkResult.proof && (
              <dl className="kv">
                <div><dt>Policy ID</dt><dd className="mono">{zkResult.proof.policyId}</dd></div>
                <div><dt>Asset</dt><dd className="mono">{zkResult.proof.asset}</dd></div>
                <div><dt>Nonce</dt><dd className="mono">{zkResult.proof.nonce}</dd></div>
                <div><dt>Nullifier</dt><dd className="mono">{zkResult.proof.nullifier}</dd></div>
                <div><dt>Intent hash</dt><dd className="mono">{zkResult.proof.intentHash}</dd></div>
                <div><dt>nowTs (execution time)</dt><dd>{fmtTs(zkResult.proof.nowTs)}</dd></div>
                <div><dt>Spend-state transition</dt><dd className="mono">{zkResult.proof.spendStateBefore} → {zkResult.proof.spendStateAfter}</dd></div>
                <div><dt>Policy commitment</dt><dd className="mono">{zkResult.proof.policyCommitment}</dd></div>
                <div><dt>Allowlist root</dt><dd className="mono">{zkResult.proof.allowlistRoot}</dd></div>
              </dl>
            )}
          </div>
        )}
      </section>

      </>)}
      {view === "batches" && (<>
      <section aria-label="Batches" id="batches">
        <h2>Batches</h2>
        <p className="hint">
          Anchored Merkle batches read from the ComplianceAnchor contract
          {totalAnchored != null ? ` · ${totalAnchored.toString()} receipt(s) anchored in total` : ""}.
          Compare a receipt&rsquo;s batch root above against these onchain roots.
        </p>
        {batchError && <p className="error">{batchError}</p>}
        {!batchError && batches.length === 0 && <p className="hint">Load batches above to see the Merkle roots anchored onchain.</p>}
        {batches.length > 0 && (
          <table>
            <thead>
              <tr><th>Batch</th><th>Root</th><th>Receipts</th><th>First index</th><th>Submitter</th><th>Timestamp</th></tr>
            </thead>
            <tbody>
              {batches.map((b) => (
                <tr key={b.batchIndex.toString()}>
                  <td>#{b.batchIndex.toString()}</td>
                  <td className="mono">{b.root as Hex}</td>
                  <td>{b.receiptCount.toString()}</td>
                  <td>{b.firstReceiptIndex.toString()}</td>
                  <td className="mono">{short(b.submitter)}</td>
                  <td>{fmtTs(b.timestamp)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      </>)}
      {view === "how" && (<>
      <section aria-label="How Horkos works" id="how">
        <h2>The Oath</h2>
        <p className="hint">Three laws govern every agent on Horkos — none of them can be quietly rewritten.</p>
        <div className="steps">
          <div className="step-card">
            <span className="step-num">01</span>
            <h3>Swear the Oath</h3>
            <p>The owner sets an immutable policy — spend caps, allowlisted targets, expiry. It cannot be loosened in secret: change means revoke and re-swear, in public.</p>
          </div>
          <div className="step-card">
            <span className="step-num">02</span>
            <h3>Act Under Law</h3>
            <p>The agent signs intents with a scoped session key — never your master key. The registry executes only if every rule passes, atomically, or not at all.</p>
          </div>
          <div className="step-card">
            <span className="step-num">03</span>
            <h3>Render Account</h3>
            <p>Every execution becomes a receipt: Merkle-anchored onchain and provable in zero knowledge. Anyone — DAO, auditor, rival — can verify.</p>
          </div>
        </div>
      </section>

      </>)}
      <footer className="site-footer">
        <div className="foot-word">horkos</div>
        <p className="hint">
          Verification is client-side only: the page stays correct with the receipts service
          fully untrusted. Anchoring proves a receipt existed at anchor time; validity still
          rests on the receipt&rsquo;s own fields (see the SDK verifier) — this dashboard
          recomputes, it does not attest.
        </p>
      </footer>
      <Dialog open={selectedEntry != null} onOpenChange={(o) => { if (!o) setSelectedIdx(null); }}>
        {selectedEntry && selectedIdx != null && (
          <DialogContent className="drawer-panel" closeIcon={false} aria-describedby={undefined}>
            <div className="close-row">
              <DialogTitle>{humanAction(selectedEntry.receipt)}</DialogTitle>
              <DialogClose asChild>
                <button type="button" className="secondary">Close</button>
              </DialogClose>
            </div>
            <dl className="kv">
              <div><dt>Status</dt><dd><span className={`badge ${selectedEntry.status === "anchored" ? "ok" : selectedEntry.status === "orphaned" ? "bad" : "warn"}`}>{selectedEntry.status}</span></dd></div>
              <div><dt>Valid</dt><dd>{selectedEntry.receipt.valid ? <span className="badge ok">valid</span> : <span className="badge bad">invalid</span>}</dd></div>
              <div><dt>Policy · nonce</dt><dd className="mono">{selectedEntry.receipt.policyId} · {selectedEntry.receipt.nonce}</dd></div>
              <div><dt>Target</dt><dd>
                {explorerAddressUrl(selectedEntry.receipt.chainId, selectedEntry.receipt.targetContract) ? (
                  <a className="ext-link mono" href={explorerAddressUrl(selectedEntry.receipt.chainId, selectedEntry.receipt.targetContract)!} target="_blank" rel="noreferrer">{short(selectedEntry.receipt.targetContract)}</a>
                ) : <span className="mono">{short(selectedEntry.receipt.targetContract)}</span>}
              </dd></div>
              <div><dt>Selector</dt><dd className="mono">{selectedEntry.receipt.functionSelector}</dd></div>
              <div><dt>Value</dt><dd className="mono">{selectedEntry.receipt.valueWei} wei</dd></div>
              {(selectedEntry.receipt.tokenIn !== ZERO_ADDRESS || selectedEntry.receipt.tokenAmount !== "0") && (
                <div><dt>Token leg</dt><dd className="mono">{selectedEntry.receipt.tokenAmount} of {short(selectedEntry.receipt.tokenIn)} → {short(selectedEntry.receipt.tokenOut)}</dd></div>
              )}
              <div><dt>Block · chain</dt><dd>{selectedEntry.receipt.blockNumber} · {chainName(selectedEntry.receipt.chainId)}</dd></div>
              <div><dt>Timestamp</dt><dd>{fmtTs(selectedEntry.receipt.timestamp)}</dd></div>
              <div><dt>Intent hash</dt><dd className="mono">{short(selectedEntry.receipt.intentHash, 18)}</dd></div>
              <div><dt>Batch · leaf</dt><dd>{selectedEntry.batchIndex != null ? `#${selectedEntry.batchIndex}` : "—"} · leaf {selectedEntry.leafIndex ?? "—"}</dd></div>
            </dl>
            {explorerTxUrl(selectedEntry.receipt.chainId, selectedEntry.receipt.executedTxHash) && (
              <p><a className="ext-link" href={explorerTxUrl(selectedEntry.receipt.chainId, selectedEntry.receipt.executedTxHash)!} target="_blank" rel="noreferrer">View transaction on explorer</a></p>
            )}
            <h3 style={{ fontSize: 15, marginTop: 22 }}>Merkle inclusion path</h3>
            {merkleSteps(selectedEntry).length === 0 ? (
              <p className="hint">No proof attached to this entry (not anchored yet).</p>
            ) : (
              <div className="merkle-steps">
                {merkleSteps(selectedEntry).map((st) => (
                  <div className="merkle-step" key={st.level}>
                    <span className="lvl">L{st.level}</span>
                    <span>sibling on the {st.side}</span>
                    <span className="mono">{short(st.sibling, 14)}</span>
                  </div>
                ))}
              </div>
            )}
            <div className="row-actions">
              <button type="button" onClick={() => verifyEntry(selectedIdx, selectedEntry)}>Verify inclusion</button>
            </div>
            {verifications[selectedIdx] && (
              <div>
                {verifications[selectedIdx]!.ok ? (
                  <span className="badge ok">✓ verified locally</span>
                ) : (
                  <span className="badge bad">✗ failed</span>
                )}
                {verifications[selectedIdx]!.leaf && <div className="mono">leaf {short(verifications[selectedIdx]!.leaf, 18)}</div>}
                {!verifications[selectedIdx]!.ok && <div className="hint">{verifications[selectedIdx]!.reason}</div>}
              </div>
            )}
            <p className="hint">Anchored proves this receipt existed at anchor time. For a zero-knowledge attestation of the same intent, use the Verify ZK panel with its intent hash.</p>
                    </DialogContent>
        )}
      </Dialog>

    </main>
    </div>
  );
}
