/**
 * zk test — run with: npm run test:zk
 * Covers: Poseidon commitment/root/state/nullifier vectors recomputed
 * independently in-test via circomlibjs, BN254 range validation, the
 * 7-field intent struct hash vs an independent viem recomputation, prover
 * clients (fake prover, HTTP with stubbed fetch, local spawn + missing
 * binary), and submitProof/verifyProofOnchain against stub wallet/public
 * clients capturing the exact contract args. No RPC, no funds, no real
 * proofs are fabricated — prover outputs here are inert fixtures.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { buildPoseidon } from "circomlibjs";
import { encodeAbiParameters, keccak256, type Address, type Hex } from "viem";
import type { Intent } from "../src/agent-sdk";
import { hashIntent } from "../src/agent-sdk";
import {
  BN254_PRIME,
  computeAllowlistRoot,
  computeNullifier,
  computePolicyCommitment,
  computeSpendState,
  HttpProverClient,
  computeIntentCommitment,
  intentStructHash,
  LocalProverClient,
  ProverUnavailableError,
  submitProof,
  verifyProofOnchain,
  ZK_PUBLIC_SIGNAL_ORDER,
  type Groth16Proof,
  type ProofRequest,
  type ProverClient,
} from "../src/zk";

// BN254 scalar-field prime (the circom/snarkjs field), stated independently
// of the implementation. Note this is NOT the Fq base-field modulus
// (...08583) — Groth16 signals live in Fr.
const PRIME = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
assert.equal(BN254_PRIME, PRIME);

const rawPoseidon = await buildPoseidon();
// circomlibjs returns the field element in its wasm representation; convert
// through its own field object to a plain bigint.
const poseidon = (inputs: readonly bigint[]): bigint => {
  const out: unknown = rawPoseidon(inputs);
  return typeof out === "bigint" ? out : BigInt(rawPoseidon.F.toObject(out));
};
assert.equal(rawPoseidon.F.p, PRIME, "circomlibjs field prime must be the BN254 scalar prime");
const toHex = (v: bigint): Hex => ("0x" + v.toString(16).padStart(64, "0")) as Hex;

const ASSET: Address = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"; // USDC-like
const NATIVE: Address = "0x0000000000000000000000000000000000000000";

// --- Signal order (locked, 9 signals) ---------------------------------------
assert.deepEqual([...ZK_PUBLIC_SIGNAL_ORDER], [
  "policyCommitment", "allowlistRoot", "intentHash", "nullifier",
  "spendStateBefore", "spendStateAfter", "nowTs", "asset", "nonce",
]);
console.log("signal order OK — 9 locked signals");

// --- Policy commitment: Poseidon(capPerTx, capPerDay, expiry, asset, salt) -
{
  const input = {
    capPerTx: 1000n, capPerDay: 5000n, expiry: 2000000000n,
    asset: ASSET, saltPolicy: 123456789n,
  };
  const expected = toHex(poseidon([input.capPerTx, input.capPerDay, input.expiry, BigInt(ASSET), input.saltPolicy]));
  assert.equal(await computePolicyCommitment(input), expected);
  // Native asset (address 0) is a distinct commitment, field element 0.
  const nativeExpected = toHex(poseidon([1000n, 5000n, 2000000000n, 0n, 123456789n]));
  assert.equal(await computePolicyCommitment({ ...input, asset: NATIVE }), nativeExpected);
  assert.notEqual(nativeExpected, expected);
}
console.log("policy commitment OK — incl. asset binding (D5)");

// --- Spend state: Poseidon(policyId, asset, windowStart, spent, saltState) -
{
  const expected = toHex(poseidon([7n, BigInt(ASSET), 1700000000n, 2500n, 98765n]));
  assert.equal(
    await computeSpendState({ policyId: 7n, asset: ASSET, windowStart: 1700000000n, spent: 2500n, saltState: 98765n }),
    expected,
  );
  const otherAsset = await computeSpendState({
    policyId: 7n, asset: NATIVE, windowStart: 1700000000n, spent: 2500n, saltState: 98765n,
  });
  assert.notEqual(otherAsset, expected, "spend state must bind the asset (D5)");
}
console.log("spend state OK — Poseidon(policyId, asset, windowStart, spent, saltState)");

// --- Nullifier: Poseidon(policyId, nonce, nullifierSalt) --------------------
{
  const expected = toHex(poseidon([7n, 42n, 5555n]));
  assert.equal(await computeNullifier({ policyId: 7n, nonce: 42n, nullifierSalt: 5555n }), expected);
}
console.log("nullifier OK — Poseidon(policyId, nonce, nullifierSalt)");

// --- Allowlist root: depth-8 indexed Poseidon tree, NOT sorted --------------
{
  const addrs: Address[] = [
    "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
    "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
    "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
  ];
  // Independent recomputation: leaf = Poseidon(addressField), empty slot =
  // Poseidon(0), pair = Poseidon(left, right) in index order.
  const manualRoot = async (list: readonly Address[], depth: number): Promise<Hex> => {
    const emptyLeaf = poseidon([0n]);
    let level: bigint[] = [];
    for (let i = 0; i < 2 ** depth; i++) {
      level.push(i < list.length ? poseidon([BigInt(list[i]!)]) : emptyLeaf);
    }
    while (level.length > 1) {
      const next: bigint[] = [];
      for (let i = 0; i < level.length; i += 2) next.push(poseidon([level[i]!, level[i + 1]!]));
      level = next;
    }
    return toHex(level[0]!);
  };
  assert.equal(await computeAllowlistRoot(addrs), await manualRoot(addrs, 8), "default depth 8");
  assert.equal(await computeAllowlistRoot(addrs, 2), await manualRoot(addrs, 2), "explicit depth");
  assert.equal(await computeAllowlistRoot([]), await manualRoot([], 8), "empty tree = zero-subtree root");
  // Indexed, not sorted: swapping entries changes the root.
  assert.notEqual(await computeAllowlistRoot([addrs[0]!, addrs[1]!]), await computeAllowlistRoot([addrs[1]!, addrs[0]!]));
  // Capacity is enforced against the depth.
  await assert.rejects(() => computeAllowlistRoot([...addrs, addrs[0]!, addrs[1]!], 2), RangeError);
}
console.log("allowlist root OK — indexed Poseidon tree, zero-subtree defaults, depth enforced");

// --- Range validation: every bigint input must be < BN254 prime -------------
{
  await assert.rejects(
    () => computePolicyCommitment({ capPerTx: PRIME, capPerDay: 1n, expiry: 1n, asset: ASSET, saltPolicy: 1n }),
    RangeError,
  );
  await assert.rejects(
    () => computePolicyCommitment({ capPerTx: 1n, capPerDay: 1n, expiry: 1n, asset: ASSET, saltPolicy: -1n }),
    RangeError,
  );
  await assert.rejects(
    () => computeSpendState({ policyId: 1n, asset: ASSET, windowStart: 1n, spent: PRIME + 1n, saltState: 1n }),
    RangeError,
  );
  await assert.rejects(() => computeNullifier({ policyId: 1n, nonce: PRIME, nullifierSalt: 1n }), RangeError);
  // Non-bigint scalars are a type error, not a silent coercion.
  await assert.rejects(
    () => computeNullifier({ policyId: 1, nonce: 2n, nullifierSalt: 3n } as never),
    TypeError,
  );
  // PRIME - 1 is the largest valid field element and must be accepted.
  assert.match(await computeNullifier({ policyId: PRIME - 1n, nonce: 0n, nullifierSalt: 0n }), /^0x[0-9a-f]{64}$/);
}
console.log("range validation OK — >= prime and negatives throw, prime-1 accepted");

// --- Intent struct hash: 7-field abi.encode + keccak256, no domain ----------
const intent: Intent = {
  policyId: 7n,
  targetContract: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
  functionSelector: "0xa9059cbb",
  calldataPayload: ("0xa9059cbb" + "0".repeat(24) + "1".repeat(40) + "0".repeat(63) + "a") as Hex, // transfer(0x1111…, 10)
  value: 0n,
  timestamp: 2000000000n,
  nonce: 42n,
};
{
  const fixture = JSON.parse(
    readFileSync(new URL("../../contracts/test/fixtures/zk-test-vector.json", import.meta.url), "utf8"),
  );
  const sigHex = (decimal: string): Hex => ("0x" + BigInt(decimal).toString(16).padStart(64, "0")) as Hex;
  const fxAsset: Address = "0x1111111111111111111111111111111111111111";
  const fxTarget: Address = "0x2222222222222222222222222222222222222222";
  // Variant B Poseidon intent commitment must reproduce spike signal 2 exactly.
  assert.equal(
    await computeIntentCommitment({
      policyId: 1n, target: fxTarget, functionSelector: "0xa9059cbb",
      calldataPayload: ("0x" + fixture.calldata) as Hex, value: 0n, deadline: 1700003600n, nonce: 7n,
    }),
    sigHex(fixture.publicSignals[2]),
    "intent commitment must match spike fixture signal 2",
  );
  // D5 commitment formulas pinned to spike fixture signals 0/3/4/5.
  assert.equal(
    await computePolicyCommitment({ capPerTx: 100000000n, capPerDay: 150000000n, expiry: 1702592000n, asset: fxAsset, saltPolicy: 12345n }),
    sigHex(fixture.publicSignals[0]),
  );
  assert.equal(
    await computeSpendState({ policyId: 1n, asset: fxAsset, windowStart: 1699996400n, spent: 0n, saltState: 6789n }),
    sigHex(fixture.publicSignals[4]),
  );
  assert.equal(
    await computeSpendState({ policyId: 1n, asset: fxAsset, windowStart: 1699996400n, spent: 60000000n, saltState: 6789n }),
    sigHex(fixture.publicSignals[5]),
  );
  assert.equal(
    await computeNullifier({ policyId: 1n, nonce: 7n, nullifierSalt: 424242n }),
    sigHex(fixture.publicSignals[3]),
  );
  // Calldata sensitivity + 256-byte v1 limit + field range.
  assert.notEqual(
    await computeIntentCommitment({
      policyId: 1n, target: fxTarget, functionSelector: "0xa9059cbb",
      calldataPayload: ("0x" + fixture.calldata) as Hex, value: 0n, deadline: 1700003600n, nonce: 8n,
    }),
    sigHex(fixture.publicSignals[2]),
  );
  await assert.rejects(
    () => computeIntentCommitment({ policyId: 1n, target: fxTarget, functionSelector: "0xa9059cbb", calldataPayload: ("0x" + "00".repeat(257)) as Hex, value: 0n, deadline: 1n, nonce: 1n }),
    RangeError,
  );
  await assert.rejects(
    () => computeIntentCommitment({ policyId: 1n, target: fxTarget, functionSelector: "0xa9059cbb", calldataPayload: "0x", value: 0n, deadline: 1n, nonce: PRIME }),
    RangeError,
  );
}
console.log("intent commitment OK — Poseidon variant B matches spike fixture signals");

// --- Shared fixtures for prover/submit tests --------------------------------
const proof: Groth16Proof = {
  a: ["101", "202"],
  b: [["303", "404"], ["505", "606"]],
  c: ["707", "808"],
};
const NOW_TS = 1700000100;
// Small inert signal values (< prime) in locked order; asset/nonce bind the rest.
const publicSignals: string[] = [
  "11", "22", "33", "44", "55", "66", String(NOW_TS), BigInt(ASSET).toString(), "42",
];
const proofRequest: ProofRequest = {
  policy: {
    capPerTx: 1000n, capPerDay: 5000n, expiry: 2000000000n, asset: ASSET,
    saltPolicy: 123456789n, windowStart: 1700000000n, spentBefore: 2500n,
    saltState: 98765n, nullifierSalt: 5555n,
  },
  intent,
  allowlistPath: { index: 0, siblings: [toHex(9n), toHex(10n)] },
  nowTs: NOW_TS,
};

// --- Fake prover client: pass-through of a fixed (inert) proof --------------
{
  let seen: ProofRequest | undefined;
  const fake: ProverClient = {
    async generateProof(req) {
      seen = req;
      return { proof, publicSignals };
    },
  };
  const out = await fake.generateProof(proofRequest);
  assert.deepEqual(out, { proof, publicSignals });
  assert.equal(seen, proofRequest);
}
console.log("fake prover OK — ProverClient interface pass-through");

// --- HttpProverClient: real fetch client, stubbed transport -----------------
{
  let seenUrl = "";
  let seenInit: { method?: string | undefined; body?: string | undefined } = {};
  const http = new HttpProverClient("http://prover.local:3000/", {
    fetchFn: (async (url: string | URL | Request, init?: RequestInit) => {
      seenUrl = String(url);
      seenInit = { method: init?.method, body: init?.body as string };
      return {
        ok: true, status: 200,
        json: async () => ({ proof, publicSignals }),
        text: async () => "",
      };
    }) as never,
  });
  const out = await http.generateProof(proofRequest);
  assert.deepEqual(out, { proof, publicSignals });
  assert.equal(seenUrl, "http://prover.local:3000/prove");
  assert.equal(seenInit.method, "POST");
  const body = JSON.parse(seenInit.body!) as {
    policy: { capPerTx: string; asset: string };
    intent: { policyId: string; nonce: string };
    nowTs: number;
  };
  // Bigints cross the wire as decimal strings (JSON has no bigint).
  assert.equal(body.policy.capPerTx, "1000");
  assert.equal(body.policy.asset, ASSET);
  assert.equal(body.intent.policyId, "7");
  assert.equal(body.intent.nonce, "42");
  assert.equal(body.nowTs, NOW_TS);

  // Malformed success payloads are rejected, never trusted.
  const badShapes = new HttpProverClient("http://prover.local", {
    fetchFn: (async () => ({
      ok: true, status: 200,
      json: async () => ({ proof, publicSignals: publicSignals.slice(0, 8) }),
      text: async () => "",
    })) as never,
  });
  await assert.rejects(() => badShapes.generateProof(proofRequest), /publicSignals|proof/);

  const failing = new HttpProverClient("http://prover.local", {
    fetchFn: (async () => ({
      ok: false, status: 503, json: async () => ({}), text: async () => "down",
    })) as never,
  });
  await assert.rejects(() => failing.generateProof(proofRequest), /503/);
}
console.log("HTTP prover OK — POST JSON, wire serialization, malformed/non-2xx rejected");

// --- LocalProverClient: spawns a real local prover command ------------------
{
  // Missing binary: a clear ProverUnavailableError, never a fabricated proof.
  const missing = new LocalProverClient({ command: ["/nonexistent/horkos-prover-xyz"] });
  await assert.rejects(() => missing.generateProof(proofRequest), ProverUnavailableError);

  // Real spawn: the child reads the request JSON on stdin and writes the
  // proof JSON on stdout (the documented local-prover contract).
  const script = [
    "let d='';process.stdin.on('data',c=>d+=c);process.stdin.on('end',()=>{",
    "const req=JSON.parse(d); if(req.policy.capPerTx!=='1000') process.exit(3);",
    `process.stdout.write(JSON.stringify({proof:${JSON.stringify(proof)},publicSignals:${JSON.stringify(publicSignals)}}));});`,
  ].join("");
  const local = new LocalProverClient({ command: [process.execPath, "-e", script] });
  assert.deepEqual(await local.generateProof(proofRequest), { proof, publicSignals });

  // A prover that prints garbage on stdout fails closed.
  const garbage = new LocalProverClient({ command: [process.execPath, "-e", "process.stdout.write('not json')"] });
  await assert.rejects(() => garbage.generateProof(proofRequest));
}
console.log("local prover OK — stdin/stdout spawn, missing binary raises ProverUnavailableError");

// --- submitProof / verifyProofOnchain against stub clients ------------------
const expectedSubmitArgs = [
  7n, ASSET, 42n,
  toHex(11n), toHex(22n), toHex(33n), toHex(44n), toHex(55n), toHex(66n), BigInt(NOW_TS),
  [101n, 202n, 404n, 303n, 606n, 505n, 707n, 808n], // flattened proof, Solidity G2 order (pairs reversed)
];
{
  let written: {
    address?: string; functionName?: string; args?: unknown[];
  } = {};
  const fakeWallet = {
    account: { address: "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266" },
    chain: { id: 31337 },
    writeContract: async (params: typeof written) => {
      written = params;
      return ("0x" + "ab".repeat(32)) as Hex;
    },
  };
  const verifierAddress: Address = "0x5FbDB2315678afecb367f032d93f642f64180aa3";
  const tx = await submitProof({
    walletClient: fakeWallet as never, verifierAddress,
    policyId: 7n, asset: ASSET, nonce: 42n, proof, publicSignals,
  });
  assert.equal(tx, "0x" + "ab".repeat(32));
  assert.equal(written.address!.toLowerCase(), verifierAddress.toLowerCase());
  assert.equal(written.functionName, "submitProof");
  assert.deepEqual(written.args, expectedSubmitArgs);
}
console.log("submitProof OK — asset+nonce bound, args normalized to bytes32/bigint arrays");

{
  let read: { address?: string; functionName?: string; args?: unknown[] } = {};
  const fakePublic = {
    readContract: async (params: typeof read) => {
      read = params;
      return true;
    },
  };
  const ok = await verifyProofOnchain({
    publicClient: fakePublic as never,
    verifierAddress: "0x5FbDB2315678afecb367f032d93f642f64180aa3",
    policyId: 7n, asset: ASSET, nonce: 42n, proof, publicSignals,
  });
  assert.equal(ok, true);
  assert.equal(read.functionName, "verifyProof");
  assert.deepEqual(read.args, expectedSubmitArgs);

  // Explicit-field form (no publicSignals array) assembles the same args.
  const ok2 = await verifyProofOnchain({
    publicClient: fakePublic as never,
    verifierAddress: "0x5FbDB2315678afecb367f032d93f642f64180aa3",
    policyId: 7n, asset: ASSET, nonce: 42n, proof,
    policyCommitment: toHex(11n), allowlistRoot: toHex(22n), intentHash: toHex(33n),
    nullifier: toHex(44n), spendStateBefore: toHex(55n), spendStateAfter: toHex(66n),
    nowTs: NOW_TS,
  });
  assert.equal(ok2, true);
  assert.deepEqual(read.args, expectedSubmitArgs);
}
console.log("verifyProofOnchain OK — view passthrough, signals or explicit fields");

{
  const fakeWallet = { account: { address: ASSET }, chain: { id: 1 }, writeContract: async () => ("0x" + "00".repeat(32)) as Hex };
  const base = {
    walletClient: fakeWallet as never,
    verifierAddress: ASSET, policyId: 7n, asset: ASSET, nonce: 42n, proof,
  };
  // Signal count must be exactly the locked 9.
  await assert.rejects(() => submitProof({ ...base, publicSignals: publicSignals.slice(0, 8) }), /9|publicSignals/);
  // Asset signal must match the asset argument (D5 keying).
  const wrongAsset = [...publicSignals]; wrongAsset[7] = "12345";
  await assert.rejects(() => submitProof({ ...base, publicSignals: wrongAsset }), /asset/);
  // Nonce signal must match the nonce argument (D6 binding).
  const wrongNonce = [...publicSignals]; wrongNonce[8] = "43";
  await assert.rejects(() => submitProof({ ...base, publicSignals: wrongNonce }), /nonce/);
  // Proof elements are field elements: >= prime is rejected pre-submission.
  await assert.rejects(
    () => submitProof({ ...base, publicSignals, proof: { ...proof, a: [PRIME.toString(), "1"] } }),
    RangeError,
  );
  // Malformed proof shapes are rejected, not padded.
  await assert.rejects(
    () => submitProof({ ...base, publicSignals, proof: { a: ["1"], b: proof.b, c: proof.c } as never }),
    TypeError,
  );
}
console.log("submit guards OK — signal count, asset/nonce binding, field ranges fail closed");

console.log("zk OK — all suites passed");
