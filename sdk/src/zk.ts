/**
 * zk.ts — Horkos Phase 4 TS ZK client (spec §5.3, resolutions D5–D9).
 *
 * This module is the public half of the ZK stack: Poseidon commitments via
 * `circomlibjs` (must match the private circuit's Poseidon bit-for-bit),
 * the intent struct hash the circuit binds, prover clients, and the
 * onchain submit/verify helpers for `ZKComplianceVerifier`.
 *
 * CUSTODY (D9): local proving is the privacy path. Salts and witnesses live
 * with the owner/agent locally; `LocalProverClient` shells out to a local
 * prover binary and hands it the request on stdin. `HttpProverClient` is a
 * real fetch client for a hosted prover, but sending private policy fields
 * to one is confidentiality-trusted convenience — no hosted prover is
 * operated in Phase 4, and neither client ever fabricates a proof: a
 * missing binary, a failed request, or a malformed response throws.
 *
 * COMMITMENT FORMULAS (D5, asset-keyed):
 *   policyCommitment = Poseidon(capPerTx, capPerDay, expiry, asset, saltPolicy)
 *   spendState       = Poseidon(policyId, asset, windowStart, spent, saltState)
 *   nullifier        = Poseidon(policyId, nonce, nullifierSalt)
 *   allowlistRoot    = depth-8 indexed Poseidon tree (NOT sorted pairs),
 *                      leaf = Poseidon(addressField), pair = Poseidon(l, r)
 *                      by index; empty slots use the zero-subtree leaf
 *                      Poseidon(0) (the leaf of the zero address).
 *
 * PUBLIC SIGNALS (locked order, 9): policyCommitment, allowlistRoot,
 * intentHash, nullifier, spendStateBefore, spendStateAfter, nowTs,
 * asset, nonce.
 *
 * FIELD DISCIPLINE: every bigint entering a Poseidon hash, a proof request,
 * a public signal, or a proof element must be a BN254 scalar-field element
 * (0 <= x < BN254_PRIME); anything else throws before any signing/sending.
 */
import { buildPoseidon } from "circomlibjs";
import {
  bytesToBigInt,
  encodeAbiParameters,
  hexToBytes,
  getAddress,
  isAddress,
  isHex,
  keccak256,
  type Account,
  type Address,
  type Chain,
  type Hex,
  type PublicClient,
  type Transport,
  type WalletClient,
} from "viem";
import { zkComplianceVerifierAbi } from "./abi";
import type { Intent } from "./agent-sdk";

/** BN254 scalar-field prime (Fr) — the circom/snarkjs circuit field. */
export const BN254_PRIME =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

/** Locked public-signal order (index = signal position). MUST match circuit. */
export const ZK_PUBLIC_SIGNAL_ORDER = [
  "policyCommitment",
  "allowlistRoot",
  "intentHash",
  "nullifier",
  "spendStateBefore",
  "spendStateAfter",
  "nowTs",
  "asset",
  "nonce",
] as const;
export type ZkPublicSignalName = (typeof ZK_PUBLIC_SIGNAL_ORDER)[number];

/** Raised when a prover (local binary or HTTP endpoint) is unavailable. */
export class ProverUnavailableError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "ProverUnavailableError";
  }
}

/**
 * Validate that `value` is a canonical BN254 field element. Circuit inputs
 * outside [0, prime) would silently wrap mod p in-circuit, so the client
 * fails closed instead of hashing a lie.
 */
export function assertFieldElement(value: bigint, name: string): bigint {
  if (typeof value !== "bigint") {
    throw new TypeError(`${name} must be a bigint (got ${typeof value}); refusing to coerce`);
  }
  if (value < 0n || value >= BN254_PRIME) {
    throw new RangeError(`${name} is outside the BN254 scalar field [0, ${BN254_PRIME})`);
  }
  return value;
}

/** Parse a decimal-string / 0x-hex-string / bigint field element, range-checked. */
function parseFieldElement(value: string | bigint | number, name: string): bigint {
  if (typeof value === "bigint") return assertFieldElement(value, name);
  let parsed: bigint;
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new TypeError(`${name} number must be a non-negative safe integer (got ${value})`);
    }
    parsed = BigInt(value);
  } else if (typeof value === "string" && /^0x[0-9a-fA-F]+$/.test(value.trim())) {
    parsed = BigInt(value.trim());
  } else if (typeof value === "string" && /^[0-9]+$/.test(value.trim())) {
    parsed = BigInt(value.trim());
  } else {
    throw new TypeError(`${name} must be a decimal-string, 0x-hex-string, or bigint field element`);
  }
  return assertFieldElement(parsed, name);
}

function addressField(value: Address, name: string): bigint {
  if (typeof value !== "string" || !isAddress(value)) {
    throw new TypeError(`${name} must be an address (got ${String(value)})`);
  }
  return assertFieldElement(BigInt(getAddress(value)), name);
}

function fieldToHex(value: bigint, name: string): Hex {
  return ("0x" + assertFieldElement(value, name).toString(16).padStart(64, "0")) as Hex;
}

// ---------------------------------------------------------------------------
// Poseidon (circomlibjs) — async WASM init, cached.
// ---------------------------------------------------------------------------

type PoseidonFn = Awaited<ReturnType<typeof buildPoseidon>>;
let poseidonPromise: Promise<PoseidonFn> | undefined;

async function poseidonHash(inputs: readonly bigint[], name: string): Promise<bigint> {
  poseidonPromise ??= buildPoseidon();
  const poseidon = await poseidonPromise;
  if (poseidon.F.p !== BN254_PRIME) {
    throw new Error(
      `circomlibjs Poseidon field prime mismatch (${poseidon.F.p} != BN254 prime); refusing to hash`,
    );
  }
  const validated = inputs.map((v, i) => assertFieldElement(v, `${name}[${i}]`));
  const out: unknown = poseidon(validated);
  const value = typeof out === "bigint" ? out : poseidon.F.toObject(out);
  return assertFieldElement(BigInt(value), `${name} output`);
}

// ---------------------------------------------------------------------------
// Commitments (D5 formulas)
// ---------------------------------------------------------------------------

export interface PolicyCommitmentInput {
  capPerTx: bigint;
  capPerDay: bigint;
  expiry: bigint;
  /** Asset the commitment is keyed to: address(0) for native, else ERC-20. */
  asset: Address;
  saltPolicy: bigint;
}

/** policyCommitment = Poseidon(capPerTx, capPerDay, expiry, asset, saltPolicy). */
export async function computePolicyCommitment(input: PolicyCommitmentInput): Promise<Hex> {
  const value = await poseidonHash(
    [
      assertFieldElement(input.capPerTx, "capPerTx"),
      assertFieldElement(input.capPerDay, "capPerDay"),
      assertFieldElement(input.expiry, "expiry"),
      addressField(input.asset, "asset"),
      assertFieldElement(input.saltPolicy, "saltPolicy"),
    ],
    "computePolicyCommitment",
  );
  return fieldToHex(value, "policyCommitment");
}

export interface SpendStateInput {
  policyId: bigint;
  asset: Address;
  windowStart: bigint;
  spent: bigint;
  saltState: bigint;
}

/** spendState = Poseidon(policyId, asset, windowStart, spent, saltState). */
export async function computeSpendState(input: SpendStateInput): Promise<Hex> {
  const value = await poseidonHash(
    [
      assertFieldElement(input.policyId, "policyId"),
      addressField(input.asset, "asset"),
      assertFieldElement(input.windowStart, "windowStart"),
      assertFieldElement(input.spent, "spent"),
      assertFieldElement(input.saltState, "saltState"),
    ],
    "computeSpendState",
  );
  return fieldToHex(value, "spendState");
}

export interface NullifierInput {
  policyId: bigint;
  nonce: bigint;
  nullifierSalt: bigint;
}

/** nullifier = Poseidon(policyId, nonce, nullifierSalt). */
export async function computeNullifier(input: NullifierInput): Promise<Hex> {
  const value = await poseidonHash(
    [
      assertFieldElement(input.policyId, "policyId"),
      assertFieldElement(input.nonce, "nonce"),
      assertFieldElement(input.nullifierSalt, "nullifierSalt"),
    ],
    "computeNullifier",
  );
  return fieldToHex(value, "nullifier");
}

/** Default (locked) allowlist tree depth: 2^8 = 256 leaves. */
export const ALLOWLIST_DEFAULT_DEPTH = 8;

/**
 * Indexed depth-`depth` Poseidon allowlist tree, NOT a sorted-pair tree:
 * leaf i = Poseidon(addressField_i) (empty slots: leaf of address 0), and
 * each pair hashes as Poseidon(left, right) in index order. Order matters —
 * the same set in a different order is a different root, matching how the
 * circuit checks a membership path by index bits.
 */
export async function computeAllowlistRoot(
  addresses: readonly Address[],
  depth: number = ALLOWLIST_DEFAULT_DEPTH,
): Promise<Hex> {
  if (!Number.isInteger(depth) || depth < 0 || depth > 16) {
    throw new RangeError(`allowlist depth must be an integer in [0, 16] (got ${depth})`);
  }
  const capacity = 2 ** depth;
  if (addresses.length > capacity) {
    throw new RangeError(`allowlist has ${addresses.length} entries but depth ${depth} holds ${capacity}`);
  }
  const emptyLeaf = await poseidonHash([0n], "allowlistRoot.emptyLeaf");
  let level: bigint[] = [];
  for (let i = 0; i < capacity; i++) {
    level.push(
      i < addresses.length
        ? await poseidonHash([addressField(addresses[i]!, `addresses[${i}]`)], "allowlistRoot.leaf")
        : emptyLeaf,
    );
  }
  while (level.length > 1) {
    const next: bigint[] = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(await poseidonHash([level[i]!, level[i + 1]!], "allowlistRoot.pair"));
    }
    level = next;
  }
  return fieldToHex(level[0]!, "allowlistRoot");
}

// ---------------------------------------------------------------------------
// Intent struct hash (circuit variant A binding)
// ---------------------------------------------------------------------------

/**
 * Poseidon intent commitment (circuit variant B, adopted in the spike —
 * variant A keccak struct-hash measured 629k constraints and was rejected).
 *
 * intentCommitment = Poseidon(policyId, target, selector,
 *   Poseidon(words[8]), value, deadline, nonce)
 * where words[k] is the k-th 32-byte big-endian chunk of the calldata
 * zero-padded to 256 bytes, reduced mod the BN254 scalar field exactly as
 * circuit field-element arithmetic does. `target` is the circuit's target
 * field: the intent's targetContract for native intents, or the decoded
 * recipient for ERC-20 transfer/transferFrom intents (see the prover).
 * This is NOT the registry's EIP-712 intent hash; consumers recompute it
 * from the executed transaction (calldata + event fields) to bind a proof
 * to that execution (spec D11).
 */
export interface IntentCommitmentParams {
  policyId: bigint;
  target: Address;
  functionSelector: Hex;
  calldataPayload: Hex;
  value: bigint;
  deadline: bigint;
  nonce: bigint;
}

export async function computeIntentCommitment(params: IntentCommitmentParams): Promise<Hex> {
  assertFieldElement(params.policyId, "intentCommitment.policyId");
  assertFieldElement(params.value, "intentCommitment.value");
  assertFieldElement(params.deadline, "intentCommitment.deadline");
  assertFieldElement(params.nonce, "intentCommitment.nonce");
  if (!isAddress(params.target)) {
    throw new TypeError(`intentCommitment.target must be an address (got ${params.target})`);
  }
  if (!isHex(params.functionSelector) || params.functionSelector.length !== 10) {
    throw new TypeError(`intentCommitment.functionSelector must be bytes4 hex (got ${params.functionSelector})`);
  }
  if (!isHex(params.calldataPayload) || (params.calldataPayload.length - 2) % 2 !== 0) {
    throw new TypeError("intentCommitment.calldataPayload must be even-length 0x hex");
  }
  const bytes = hexToBytes(params.calldataPayload);
  if (bytes.length > 256) {
    throw new RangeError(`calldataPayload is ${bytes.length} bytes; ZK v1 supports at most 256 bytes (spec D5)`);
  }
  const padded = new Uint8Array(256);
  padded.set(bytes);
  const words: bigint[] = [];
  for (let k = 0; k < 8; k++) {
    words.push(bytesToBigInt(padded.subarray(k * 32, (k + 1) * 32)) % BN254_PRIME);
  }
  const wordsHash = await poseidonHash(words, "intentCalldataWords");
  const out = await poseidonHash(
    [
      params.policyId,
      BigInt(getAddress(params.target)),
      BigInt(params.functionSelector),
      wordsHash,
      params.value,
      params.deadline,
      params.nonce,
    ],
    "intentCommitment",
  );
  return fieldToHex(out, "intentCommitment");
}

/**
 * @deprecated Alias with raw-field semantics (target = intent.targetContract,
 * correct for native intents). For ERC-20 intents the circuit's target field
 * is the decoded recipient — use computeIntentCommitment with that target.
 */
export async function intentStructHash(intent: Intent): Promise<Hex> {
  return computeIntentCommitment({
    policyId: intent.policyId,
    target: intent.targetContract,
    functionSelector: intent.functionSelector,
    calldataPayload: intent.calldataPayload,
    value: intent.value,
    deadline: intent.timestamp,
    nonce: intent.nonce,
  });
}

// ---------------------------------------------------------------------------
// Proofs + prover clients
// ---------------------------------------------------------------------------

/** Groth16 proof with decimal-string field elements (snarkjs/rapidsnark shape). */
export interface Groth16Proof {
  a: [string, string];
  b: [[string, string], [string, string]];
  c: [string, string];
}

export interface ProofResult {
  proof: Groth16Proof;
  /** Exactly the 9 locked-order signals above, as decimal strings. */
  publicSignals: string[];
}

/** Private policy fields a prover needs — salts included; keep them local (D9). */
export interface ProofRequestPolicy {
  capPerTx: bigint;
  capPerDay: bigint;
  expiry: bigint;
  asset: Address;
  saltPolicy: bigint;
  windowStart: bigint;
  spentBefore: bigint;
  saltState: bigint;
  nullifierSalt: bigint;
}

export interface ProofRequest {
  policy: ProofRequestPolicy;
  intent: Intent;
  allowlistPath: { index: number; siblings: Hex[] };
  /** Execution timestamp the proof attests (unix seconds, D6). */
  nowTs: number;
}

export interface ProverClient {
  generateProof(req: ProofRequest): Promise<ProofResult>;
}

function parseProofPoint(value: unknown, name: string, dims: readonly number[]): string[][] {
  const out: string[][] = [];
  // Straight-line shape walk (dims is [2] or [2, 2]).
  const parseLeaf = (v: unknown, leafName: string): string => {
    if (typeof v !== "string" && typeof v !== "bigint") {
      throw new TypeError(`${leafName} must be a decimal-string field element`);
    }
    return parseFieldElement(v, leafName).toString();
  };
  if (dims.length === 1) {
    if (!Array.isArray(value) || value.length !== dims[0]) {
      throw new TypeError(`${name} must be an array of length ${dims[0]}`);
    }
    out.push(value.map((v, i) => parseLeaf(v, `${name}[${i}]`)));
  } else {
    if (!Array.isArray(value) || value.length !== dims[0]) {
      throw new TypeError(`${name} must be an array of length ${dims[0]}`);
    }
    value.forEach((row, i) => {
      if (!Array.isArray(row) || row.length !== dims[1]) {
        throw new TypeError(`${name}[${i}] must be an array of length ${dims[1]}`);
      }
      out.push(row.map((v, j) => parseLeaf(v, `${name}[${i}][${j}]`)));
    });
  }
  return out;
}

function parseGroth16Proof(value: unknown): Groth16Proof {
  if (typeof value !== "object" || value === null) {
    throw new TypeError("proof must be an object {a, b, c}");
  }
  const p = value as { a?: unknown; b?: unknown; c?: unknown };
  const a = parseProofPoint(p.a, "proof.a", [2]);
  const b = parseProofPoint(p.b, "proof.b", [2, 2]);
  const c = parseProofPoint(p.c, "proof.c", [2]);
  return {
    a: [a[0]![0]!, a[0]![1]!],
    b: [
      [b[0]![0]!, b[0]![1]!],
      [b[1]![0]!, b[1]![1]!],
    ],
    c: [c[0]![0]!, c[0]![1]!],
  };
}

function parsePublicSignals(value: unknown): string[] {
  if (!Array.isArray(value) || value.length !== ZK_PUBLIC_SIGNAL_ORDER.length) {
    throw new TypeError(
      `publicSignals must be an array of exactly ${ZK_PUBLIC_SIGNAL_ORDER.length} field elements (locked order)`,
    );
  }
  return value.map((v, i) => {
    if (typeof v !== "string" && typeof v !== "bigint") {
      throw new TypeError(`publicSignals[${i}] (${ZK_PUBLIC_SIGNAL_ORDER[i]}) must be a decimal-string field element`);
    }
    return parseFieldElement(v, `publicSignals[${i}] (${ZK_PUBLIC_SIGNAL_ORDER[i]})`).toString();
  });
}

/**
 * Strictly validate an untrusted prover response (HTTP body or local-prover
 * stdout). Any shape/range violation throws — a prover response is never
 * partially trusted.
 */
export function parseProofResult(raw: unknown): ProofResult {
  if (typeof raw !== "object" || raw === null) {
    throw new TypeError("prover response must be an object {proof, publicSignals}");
  }
  const r = raw as { proof?: unknown; publicSignals?: unknown };
  return {
    proof: parseGroth16Proof(r.proof),
    publicSignals: parsePublicSignals(r.publicSignals),
  };
}

/**
 * Serialize a ProofRequest to its JSON wire form: bigints become decimal
 * strings, and every scalar is range-checked first so a malformed request
 * fails locally instead of being silently reduced inside a circuit.
 */
export function serializeProofRequest(req: ProofRequest): Record<string, unknown> {
  const f = (v: bigint, name: string): string => assertFieldElement(v, name).toString();
  const nowTs =
    typeof req.nowTs === "bigint"
      ? assertFieldElement(req.nowTs, "nowTs")
      : parseFieldElement(req.nowTs, "nowTs");
  if (!Number.isInteger(req.allowlistPath.index) || req.allowlistPath.index < 0) {
    throw new RangeError(`allowlistPath.index must be a non-negative integer (got ${req.allowlistPath.index})`);
  }
  assertFieldElement(req.intent.policyId, "intent.policyId");
  assertFieldElement(req.intent.value, "intent.value");
  assertFieldElement(req.intent.timestamp, "intent.timestamp");
  assertFieldElement(req.intent.nonce, "intent.nonce");
  return {
    policy: {
      capPerTx: f(req.policy.capPerTx, "policy.capPerTx"),
      capPerDay: f(req.policy.capPerDay, "policy.capPerDay"),
      expiry: f(req.policy.expiry, "policy.expiry"),
      asset: getAddress(req.policy.asset),
      saltPolicy: f(req.policy.saltPolicy, "policy.saltPolicy"),
      windowStart: f(req.policy.windowStart, "policy.windowStart"),
      spentBefore: f(req.policy.spentBefore, "policy.spentBefore"),
      saltState: f(req.policy.saltState, "policy.saltState"),
      nullifierSalt: f(req.policy.nullifierSalt, "policy.nullifierSalt"),
    },
    intent: {
      policyId: f(req.intent.policyId, "intent.policyId"),
      targetContract: getAddress(req.intent.targetContract),
      functionSelector: req.intent.functionSelector.toLowerCase(),
      calldataPayload: req.intent.calldataPayload,
      value: f(req.intent.value, "intent.value"),
      timestamp: f(req.intent.timestamp, "intent.timestamp"),
      nonce: f(req.intent.nonce, "intent.nonce"),
    },
    allowlistPath: {
      index: req.allowlistPath.index,
      siblings: req.allowlistPath.siblings.map((s, i) => {
        if (!isHex(s)) throw new TypeError(`allowlistPath.siblings[${i}] must be 0x hex`);
        return ("0x" + parseFieldElement(s, `allowlistPath.siblings[${i}]`).toString(16).padStart(64, "0")) as Hex;
      }),
    },
    nowTs: Number(nowTs),
  };
}

/**
 * Hosted-prover client: POSTs the serialized request JSON to
 * `${baseUrl}/prove` and strictly validates the `{proof, publicSignals}`
 * response. Interface-only in Phase 4 (D9): no hosted prover is operated;
 * sending private fields here trusts the endpoint with them.
 */
export class HttpProverClient implements ProverClient {
  readonly #baseUrl: string;
  readonly #endpoint: string;
  readonly #fetchFn: typeof fetch;

  constructor(
    baseUrl: string,
    options?: { fetchFn?: typeof fetch; endpoint?: string },
  ) {
    try {
      new URL(baseUrl);
    } catch {
      throw new TypeError(`HttpProverClient baseUrl is not a valid URL: ${baseUrl}`);
    }
    this.#baseUrl = baseUrl.replace(/\/+$/, "");
    this.#endpoint = options?.endpoint ?? "/prove";
    this.#fetchFn = options?.fetchFn ?? fetch;
  }

  async generateProof(req: ProofRequest): Promise<ProofResult> {
    const url = `${this.#baseUrl}${this.#endpoint.startsWith("/") ? this.#endpoint : `/${this.#endpoint}`}`;
    let response: Response;
    try {
      response = await this.#fetchFn(url, {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify(serializeProofRequest(req)),
      });
    } catch (cause) {
      throw new ProverUnavailableError(`prover request to ${url} failed`, { cause });
    }
    if (!response.ok) {
      const snippet = (await response.text().catch(() => "")).slice(0, 500);
      throw new Error(`prover HTTP ${response.status} from ${url}${snippet ? `: ${snippet}` : ""}`);
    }
    let json: unknown;
    try {
      json = await response.json();
    } catch (cause) {
      throw new Error(`prover response from ${url} is not valid JSON`, { cause });
    }
    return parseProofResult(json);
  }
}

/**
 * Local prover client (the D9 privacy path): spawns a local prover binary,
 * writes the serialized request JSON to its stdin, and parses
 * `{proof, publicSignals}` JSON from its stdout. A missing/non-executable
 * binary, non-zero exit, or timeout raises `ProverUnavailableError` — a
 * proof is never fabricated locally.
 */
export class LocalProverClient implements ProverClient {
  readonly #command: string[];
  readonly #timeoutMs: number;

  constructor(
    commandOrOptions: { command: string[]; timeoutMs?: number } | string[] | string,
    options?: { timeoutMs?: number },
  ) {
    if (typeof commandOrOptions === "string") {
      this.#command = [commandOrOptions];
      this.#timeoutMs = options?.timeoutMs ?? 120_000;
    } else if (Array.isArray(commandOrOptions)) {
      this.#command = [...commandOrOptions];
      this.#timeoutMs = options?.timeoutMs ?? 120_000;
    } else {
      this.#command = [...commandOrOptions.command];
      this.#timeoutMs = commandOrOptions.timeoutMs ?? options?.timeoutMs ?? 120_000;
    }
    if (this.#command.length === 0 || this.#command.some((c) => typeof c !== "string" || c.length === 0)) {
      throw new TypeError("LocalProverClient requires a non-empty command (argv array)");
    }
    if (!Number.isFinite(this.#timeoutMs) || this.#timeoutMs <= 0) {
      throw new RangeError(`LocalProverClient timeoutMs must be positive (got ${this.#timeoutMs})`);
    }
  }

  async generateProof(req: ProofRequest): Promise<ProofResult> {
    const payload = JSON.stringify(serializeProofRequest(req));
    const [binary, ...args] = this.#command as [string, ...string[]];
    const { spawn } = await import("node:child_process");
    return new Promise<ProofResult>((resolve, reject) => {
      let settled = false;
      const fail = (err: Error) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(err);
        }
      };
      const child = spawn(binary, args, { stdio: ["pipe", "pipe", "pipe"] });
      const timer = setTimeout(() => {
        child.kill("SIGKILL");
        fail(new ProverUnavailableError(`local prover timed out after ${this.#timeoutMs}ms: ${binary}`));
      }, this.#timeoutMs);
      const stdout: Buffer[] = [];
      const stderr: Buffer[] = [];
      child.stdout?.on("data", (c: Buffer) => stdout.push(c));
      child.stderr?.on("data", (c: Buffer) => stderr.push(c));
      child.on("error", (cause: NodeJS.ErrnoException) => {
        fail(
          new ProverUnavailableError(
            `local prover binary unavailable (${binary}): ${cause.code ?? cause.message}`,
            { cause },
          ),
        );
      });
      child.on("close", (code) => {
        if (settled) return;
        if (code !== 0) {
          const errText = Buffer.concat(stderr).toString("utf8").trim().slice(0, 500);
          fail(
            new ProverUnavailableError(
              `local prover exited with code ${code}${errText ? `: ${errText}` : ""}`,
            ),
          );
          return;
        }
        let json: unknown;
        try {
          json = JSON.parse(Buffer.concat(stdout).toString("utf8").trim());
        } catch (cause) {
          fail(new Error("local prover stdout is not valid JSON ({proof, publicSignals} expected)", { cause }));
          return;
        }
        try {
          const result = parseProofResult(json);
          settled = true;
          clearTimeout(timer);
          resolve(result);
        } catch (err) {
          fail(err instanceof Error ? err : new Error(String(err)));
        }
      });
      child.stdin?.on("error", (cause) => {
        fail(new ProverUnavailableError(`local prover stdin failed (${binary})`, { cause }));
      });
      child.stdin?.end(`${payload}\n`);
    });
  }
}

// ---------------------------------------------------------------------------
// Onchain submit / verify (ZKComplianceVerifier)
// ---------------------------------------------------------------------------

type Bytes32Input = Hex | string | bigint;

export interface ProofCallFields {
  policyCommitment?: Bytes32Input | undefined;
  allowlistRoot?: Bytes32Input | undefined;
  /** Circuit signal `intentHashStruct` (the unit the verifier calls intentHash). */
  intentHash?: Bytes32Input | undefined;
  nullifier?: Bytes32Input | undefined;
  spendStateBefore?: Bytes32Input | undefined;
  spendStateAfter?: Bytes32Input | undefined;
  nowTs?: number | string | bigint | undefined;
}

export interface SubmitProofParams extends ProofCallFields {
  walletClient: WalletClient<Transport, Chain, Account>;
  verifierAddress: Address;
  policyId: bigint;
  /** Asset key (D5): address(0) for native, else the ERC-20 address. */
  asset: Address;
  nonce: bigint;
  proof: Groth16Proof;
  /** The 9 locked-order public signals, decimal strings from the prover. */
  publicSignals?: readonly string[];
}

export interface VerifyProofOnchainParams extends ProofCallFields {
  publicClient: PublicClient;
  verifierAddress: Address;
  policyId: bigint;
  asset: Address;
  nonce: bigint;
  proof: Groth16Proof;
  publicSignals?: readonly string[];
}

interface ResolvedProofCall {
  policyId: bigint;
  asset: Address;
  nonce: bigint;
  policyCommitment: Hex;
  allowlistRoot: Hex;
  intentHash: Hex;
  nullifier: Hex;
  spendStateBefore: Hex;
  spendStateAfter: Hex;
  nowTs: bigint;
  proof: [bigint, bigint, bigint, bigint, bigint, bigint, bigint, bigint]; // flattened [a0,a1,b00,b01,b10,b11,c0,c1]
}

/** Assemble the 9 locked-order public signals (decimal strings) from explicit fields. */
export function assembleZkPublicSignals(
  params: ProofCallFields & { asset: Address; nonce: bigint },
): string[] {
  const required = [
    params.policyCommitment, params.allowlistRoot, params.intentHash,
    params.nullifier, params.spendStateBefore, params.spendStateAfter, params.nowTs,
  ];
  if (required.some((v) => v === undefined)) {
    throw new TypeError(
      "assembleZkPublicSignals requires policyCommitment, allowlistRoot, intentHash, nullifier, spendStateBefore, spendStateAfter, and nowTs",
    );
  }
  return [
    parseFieldElement(params.policyCommitment!, "policyCommitment").toString(),
    parseFieldElement(params.allowlistRoot!, "allowlistRoot").toString(),
    parseFieldElement(params.intentHash!, "intentHash").toString(),
    parseFieldElement(params.nullifier!, "nullifier").toString(),
    parseFieldElement(params.spendStateBefore!, "spendStateBefore").toString(),
    parseFieldElement(params.spendStateAfter!, "spendStateAfter").toString(),
    parseFieldElement(params.nowTs!, "nowTs").toString(),
    addressField(params.asset, "asset").toString(),
    assertFieldElement(params.nonce, "nonce").toString(),
  ];
}

function resolveProofCall(
  params: ProofCallFields & {
    policyId: bigint;
    asset: Address;
    nonce: bigint;
    proof: Groth16Proof;
    publicSignals?: readonly string[];
  },
): ResolvedProofCall {
  const policyId = assertFieldElement(params.policyId, "policyId");
  const nonce = assertFieldElement(params.nonce, "nonce");
  const assetField = addressField(params.asset, "asset");
  const proof = parseGroth16Proof(params.proof);
  // Flattened in Solidity-ready G2 order [a0,a1,b01,b00,b11,b10,c0,c1]:
  // snarkjs pi_b pairs are reversed for the EVM verifier (exportSolidityCalldata).
  const flatProof: [bigint, bigint, bigint, bigint, bigint, bigint, bigint, bigint] = [
    BigInt(proof.a[0]), BigInt(proof.a[1]),
    BigInt(proof.b[0][1]), BigInt(proof.b[0][0]),
    BigInt(proof.b[1][1]), BigInt(proof.b[1][0]),
    BigInt(proof.c[0]), BigInt(proof.c[1]),
  ];

  let signals: bigint[];
  if (params.publicSignals !== undefined) {
    if (params.publicSignals.length !== ZK_PUBLIC_SIGNAL_ORDER.length) {
      throw new TypeError(
        `publicSignals must contain exactly ${ZK_PUBLIC_SIGNAL_ORDER.length} signals in locked order (got ${params.publicSignals.length})`,
      );
    }
    signals = params.publicSignals.map((s, i) =>
      parseFieldElement(s, `publicSignals[${i}] (${ZK_PUBLIC_SIGNAL_ORDER[i]})`),
    );
    if (signals[7] !== assetField) {
      throw new Error("publicSignals asset (index 7) does not match the asset argument (D5 asset keying)");
    }
    if (signals[8] !== nonce) {
      throw new Error("publicSignals nonce (index 8) does not match the nonce argument (D6 nonce binding)");
    }
    // Any explicit field supplied alongside must agree with its signal.
    const explicit: (Bytes32Input | number | undefined)[] = [
      params.policyCommitment, params.allowlistRoot, params.intentHash,
      params.nullifier, params.spendStateBefore, params.spendStateAfter, params.nowTs,
    ];
    explicit.forEach((v, i) => {
      if (v !== undefined && parseFieldElement(v, ZK_PUBLIC_SIGNAL_ORDER[i]!) !== signals[i]) {
        throw new Error(`explicit ${ZK_PUBLIC_SIGNAL_ORDER[i]} does not match publicSignals[${i}]`);
      }
    });
  } else {
    signals = assembleZkPublicSignals({
      policyCommitment: params.policyCommitment,
      allowlistRoot: params.allowlistRoot,
      intentHash: params.intentHash,
      nullifier: params.nullifier,
      spendStateBefore: params.spendStateBefore,
      spendStateAfter: params.spendStateAfter,
      nowTs: params.nowTs,
      asset: params.asset,
      nonce,
    }).map((s) => BigInt(s));
  }

  return {
    policyId,
    asset: getAddress(params.asset),
    nonce,
    policyCommitment: fieldToHex(signals[0]!, "policyCommitment"),
    allowlistRoot: fieldToHex(signals[1]!, "allowlistRoot"),
    intentHash: fieldToHex(signals[2]!, "intentHashStruct"),
    nullifier: fieldToHex(signals[3]!, "nullifier"),
    spendStateBefore: fieldToHex(signals[4]!, "spendStateBefore"),
    spendStateAfter: fieldToHex(signals[5]!, "spendStateAfter"),
    nowTs: signals[6]!,
    proof: flatProof,
  };
}

/**
 * Submit a proof to `ZKComplianceVerifier.submitProof`. The 9 public
 * signals (or the equivalent explicit fields) are normalized into the
 * contract's bytes32/uint256 argument list, with the asset and nonce
 * signals cross-checked against the explicit arguments before anything is
 * signed. Returns the transaction hash.
 */
export async function submitProof(params: SubmitProofParams): Promise<Hex> {
  const r = resolveProofCall(params);
  return params.walletClient.writeContract({
    account: params.walletClient.account,
    chain: params.walletClient.chain,
    address: getAddress(params.verifierAddress),
    abi: zkComplianceVerifierAbi,
    functionName: "submitProof",
    args: [
      r.policyId, r.asset, r.nonce,
      r.policyCommitment, r.allowlistRoot, r.intentHash, r.nullifier,
      r.spendStateBefore, r.spendStateAfter, r.nowTs,
      r.proof,
    ],
  });
}

/**
 * eth_call the verifier's view `verifyProof` passthrough (dashboard path).
 * Same arguments and same pre-flight checks as `submitProof`, but read-only.
 */
export async function verifyProofOnchain(params: VerifyProofOnchainParams): Promise<boolean> {
  const r = resolveProofCall(params);
  return params.publicClient.readContract({
    address: getAddress(params.verifierAddress),
    abi: zkComplianceVerifierAbi,
    functionName: "verifyProof",
    args: [
      r.policyId, r.asset, r.nonce,
      r.policyCommitment, r.allowlistRoot, r.intentHash, r.nullifier,
      r.spendStateBefore, r.spendStateAfter, r.nowTs,
      r.proof,
    ],
  });
}
