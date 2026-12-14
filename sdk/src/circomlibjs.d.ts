/**
 * Minimal ambient shim for `circomlibjs` (ships no TypeScript types).
 * Only the Poseidon slice the ZK client uses is declared.
 *
 * Runtime reality (circomlibjs 0.1.x): `buildPoseidon()` is async (WASM
 * init) and the returned function yields the field element in ffjavascript
 * wasm representation — NOT a bigint. Callers must convert through
 * `poseidon.F.toObject(...)`, whose `F.p` is the BN254 scalar-field prime.
 */
declare module "circomlibjs" {
  export interface PoseidonField {
    /** BN254 scalar-field prime. */
    readonly p: bigint;
    /** Convert a wasm-representation field element to a plain bigint. */
    toObject: (value: unknown) => bigint;
    /** Convert a bigint to the field representation (for completeness). */
    e: (value: bigint) => unknown;
    readonly zero: unknown;
    readonly one: unknown;
  }

  export interface PoseidonFunction {
    (inputs: readonly bigint[]): unknown;
    readonly F: PoseidonField;
  }

  export function buildPoseidon(): Promise<PoseidonFunction>;
}
