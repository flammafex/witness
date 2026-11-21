// WASM module loader for the `@witness/sdk` local verifier.
//
// Loads `witness_core_wasm.wasm` (the compiled `witness-core` verification
// surface — the single trust root, spec §4.3 Path A) and wraps its
// `#[no_mangle]` extern "C" exports in a typed, ergonomic API.
//
// Works in Node 18+ (via `node:fs`) and browsers (via `fetch`). The `.wasm`
// binary is checked in next to this file and copied to `dist/wasm/` on build.

import { canonicalizeWitnessJson, parseWitnessJson, toBigIntU64 } from '../json.js';
import type {
  NetworkVerificationConfig, ProofBundleVerification, ReceiptVerification,
  Retirement, U64, WitnessSignature,
} from '../types.generated.js';

export type WasmResult<T> = { ok: T } | { err: { reason: string; message: string } };
export type VerifiedKeyHistory = {
  current: NetworkVerificationConfig;
  epochs: { config: NetworkVerificationConfig; retirement: Retirement | null }[];
};

export interface WasmExports {
  memory: WebAssembly.Memory;
  alloc(len: number): number;
  dealloc(ptr: number, len: number): void;
  result_ptr(): number;
  result_len(): number;
  verify_signed_attestation(
    a: number,
    al: number,
    b: number,
    bl: number,
  ): number;
  verify_signed_tree_head(a: number, al: number, b: number, bl: number): number;
  verify_key_history(a: number, al: number, b: number, bl: number): number;
  verify_log_consistency(a: number, al: number, b: number, bl: number, c: number, cl: number): number;
  verify_log_inclusion(a: number, al: number, b: number, bl: number, c: number, cl: number): number;
  verify_receipt_with_history(a: number, al: number, b: number, bl: number, c: number, cl: number): number;
  verify_proof_bundle(
    a: number,
    al: number,
    b: number,
    bl: number,
    c: number,
    cl: number,
  ): number;
  verify_inclusion(
    a: number,
    al: number,
    idx: bigint,
    size: bigint,
    b: number,
    bl: number,
    c: number,
    cl: number,
  ): number;
  verify_consistency(
    first: bigint,
    second: bigint,
    a: number,
    al: number,
    b: number,
    bl: number,
    c: number,
    cl: number,
  ): number;
  attestation_to_bytes(a: number, al: number): number;
  merkle_tree_hash(a: number, al: number): number;
  checkpoint_encoding(a: number, al: number, t: bigint): number;
  receipt_encoding(a: number, al: number, t: bigint): number;
  key_transition_encoding(a: number, al: number, t: bigint): number;
  key_set_digest(a: number, al: number): number;
  decode_attestation_signatures(a: number, al: number): number;
}

export type WasmArg = { kind: 'bytes'; data: Uint8Array } | { kind: 'u64'; value: U64 };

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function bytes(s: string): WasmArg {
  return { kind: 'bytes', data: encoder.encode(s) };
}

function u64(value: U64): WasmArg {
  return { kind: 'u64', value };
}

function jsonInput(text: string): WasmArg {
  // Raw JSON entry points are still safe: canonicalize through lossless-json
  // before allocating and passing bytes to Rust.
  return bytes(canonicalizeWitnessJson(text));
}

let cachedInstance: WebAssembly.Instance | null = null;
let cachedModule: WitnessCoreModule | null = null;

async function loadWasmBytes(): Promise<Uint8Array> {
  const url = new URL('./witness_core_wasm.wasm', import.meta.url);
  // Node 18+: `readFileSync` accepts a file URL.
  try {
    const { readFileSync } = await import('node:fs');
    return readFileSync(url);
  } catch {
    // Browser: fetch the module URL.
    const res = await fetch(url);
    if (!res.ok) {
      throw new Error(`failed to fetch wasm module: ${res.status}`);
    }
    return new Uint8Array(await res.arrayBuffer());
  }
}

async function getInstance(): Promise<WebAssembly.Instance> {
  if (cachedInstance) return cachedInstance;
  const bytes = await loadWasmBytes();
  const { instance } = await WebAssembly.instantiate(bytes as BufferSource, {});
  cachedInstance = instance;
  return instance;
}

/** Invoke one export; kept public for low-level loader tests and adapters. */
export function invokeWasm(exports: WasmExports, fnName: string, args: WasmArg[]): WasmResult<unknown> {
  const { memory, alloc, dealloc, result_ptr, result_len } = exports;
  const allocations: Array<{ ptr: number; length: number }> = [];
  try {
    const callArgs: (number | bigint)[] = [];
    for (const arg of args) {
      if (arg.kind === 'u64') {
        callArgs.push(toBigIntU64(arg.value));
      } else {
        const ptr = alloc(arg.data.length);
        new Uint8Array(memory.buffer, ptr, arg.data.length).set(arg.data);
        allocations.push({ ptr, length: arg.data.length });
        callArgs.push(ptr, arg.data.length);
      }
    }
    const fn = exports[fnName as keyof WasmExports] as (...a: (number | bigint)[]) => number;
    fn(...callArgs);
    const len = result_len();
    const ptr = result_ptr();
    const text = decoder.decode(new Uint8Array(memory.buffer, ptr, len));
    return parseWitnessJson<WasmResult<unknown>>(text);
  } finally {
    for (const allocation of allocations) {
      dealloc(allocation.ptr, allocation.length);
    }
  }
}

/**
 * The typed WASM verification surface.
 *
 * JSON parameters are raw JSON text on purpose. Every parameter is first
 * canonicalized by `canonicalizeWitnessJson`; callers must pass the original
 * response text or use the exported `parseWitnessJson`/`stringifyWitnessJson`
 * pair rather than native `JSON.parse`.
 */
export interface WitnessCoreModule {
  verifySignedAttestation(signedJson: string, configJson: string): WasmResult<ReceiptVerification>;
  verifyReceiptWithHistory(signedJson: string, historyJson: string, pinJson: string): WasmResult<ReceiptVerification>;
  verifySignedTreeHead(sthJson: string, configJson: string): WasmResult<number>;
  verifyLogConsistency(proofJson: string, oldConfigJson: string, newConfigJson?: string): WasmResult<true>;
  verifyLogInclusion(proofJson: string, attestationJson: string, configJson: string): WasmResult<number>;
  verifyKeyHistory(historyJson: string, pinJson: string): WasmResult<VerifiedKeyHistory>;
  verifyProofBundle(
    bundleJson: string,
    historyJson: string,
    pinJson: string,
  ): WasmResult<ProofBundleVerification>;
  /** Checks only the Merkle path against the supplied root; does not authenticate the root or STH. */
  verifyInclusionPathOnly(
    leafHex: string,
    leafIndex: U64,
    treeSize: U64,
    siblingsJson: string,
    rootHex: string,
  ): WasmResult<boolean>;
  verifyConsistency(
    first: U64,
    second: U64,
    firstHashHex: string,
    secondHashHex: string,
    proofJson: string,
  ): WasmResult<boolean>;
  attestationToBytes(attestationJson: string): WasmResult<string>;
  merkleTreeHash(leavesJson: string): WasmResult<string>;
  checkpointEncoding(treeHeadJson: string, signedAt: U64): WasmResult<[string, string]>;
  receiptEncoding(attestationJson: string, signedAt: U64): WasmResult<[string, string]>;
  keyTransitionEncoding(bodyJson: string, signedAt: U64): WasmResult<[string, string]>;
  keySetDigest(configJson: string): WasmResult<string>;
  decodeAttestationSignatures(json: string): WasmResult<WitnessSignature[]>;
}

/**
 * Load (once) and return the typed WASM verification module.
 *
 * The module is cached after the first load. Callers that need to guarantee
 * the module is ready before use should `await loadWitnessCore()`.
 */
export async function loadWitnessCore(): Promise<WitnessCoreModule> {
  if (cachedModule) return cachedModule;
  const instance = await getInstance();
  const exports = instance.exports as unknown as WasmExports;

  const module: WitnessCoreModule = {
    verifySignedAttestation(signedJson, configJson) {
      return invokeWasm(exports, 'verify_signed_attestation', [
        jsonInput(signedJson),
        jsonInput(configJson),
      ]) as WasmResult<ReceiptVerification>;
    },
    verifyReceiptWithHistory(signedJson, historyJson, pinJson) {
      return invokeWasm(exports, 'verify_receipt_with_history', [
        jsonInput(signedJson), jsonInput(historyJson), jsonInput(pinJson),
      ]) as WasmResult<ReceiptVerification>;
    },
    verifySignedTreeHead(sthJson, configJson) {
      return invokeWasm(exports, 'verify_signed_tree_head', [
        jsonInput(sthJson),
        jsonInput(configJson),
      ]) as WasmResult<number>;
    },
    verifyLogConsistency(proofJson, oldConfigJson, newConfigJson = oldConfigJson) {
      return invokeWasm(exports, 'verify_log_consistency', [
        jsonInput(proofJson),
        jsonInput(oldConfigJson),
        jsonInput(newConfigJson),
      ]) as WasmResult<true>;
    },
    verifyLogInclusion(proofJson, attestationJson, configJson) {
      return invokeWasm(exports, 'verify_log_inclusion', [
        jsonInput(proofJson), jsonInput(attestationJson), jsonInput(configJson),
      ]) as WasmResult<number>;
    },
    verifyKeyHistory(historyJson, pinJson) {
      return invokeWasm(exports, 'verify_key_history', [
        jsonInput(historyJson), jsonInput(pinJson),
      ]) as WasmResult<VerifiedKeyHistory>;
    },
    verifyProofBundle(bundleJson, historyJson, pinJson) {
      return invokeWasm(exports, 'verify_proof_bundle', [
        jsonInput(bundleJson),
        jsonInput(historyJson),
        jsonInput(pinJson),
      ]) as WasmResult<ProofBundleVerification>;
    },
    verifyInclusionPathOnly(leafHex, leafIndex, treeSize, siblingsJson, rootHex) {
      return invokeWasm(exports, 'verify_inclusion', [
        bytes(leafHex),
        u64(leafIndex),
        u64(treeSize),
        jsonInput(siblingsJson),
        bytes(rootHex),
      ]) as WasmResult<boolean>;
    },
    verifyConsistency(first, second, firstHashHex, secondHashHex, proofJson) {
      return invokeWasm(exports, 'verify_consistency', [
        u64(first),
        u64(second),
        bytes(firstHashHex),
        bytes(secondHashHex),
        jsonInput(proofJson),
      ]) as WasmResult<boolean>;
    },
    attestationToBytes(attestationJson) {
      return invokeWasm(exports, 'attestation_to_bytes', [
        jsonInput(attestationJson),
      ]) as WasmResult<string>;
    },
    merkleTreeHash(leavesJson) {
      return invokeWasm(exports, 'merkle_tree_hash', [
        jsonInput(leavesJson),
      ]) as WasmResult<string>;
    },
    checkpointEncoding(treeHeadJson, signedAt) {
      return invokeWasm(exports, 'checkpoint_encoding', [
        jsonInput(treeHeadJson), u64(signedAt),
      ]) as WasmResult<[string, string]>;
    },
    receiptEncoding(attestationJson, signedAt) {
      return invokeWasm(exports, 'receipt_encoding', [
        jsonInput(attestationJson), u64(signedAt),
      ]) as WasmResult<[string, string]>;
    },
    keyTransitionEncoding(bodyJson, signedAt) {
      return invokeWasm(exports, 'key_transition_encoding', [
        jsonInput(bodyJson), u64(signedAt),
      ]) as WasmResult<[string, string]>;
    },
    keySetDigest(configJson) {
      return invokeWasm(exports, 'key_set_digest', [
        jsonInput(configJson),
      ]) as WasmResult<string>;
    },
    decodeAttestationSignatures(json) {
      return invokeWasm(exports, 'decode_attestation_signatures', [
        jsonInput(json),
      ]) as WasmResult<WitnessSignature[]>;
    },
  };

  cachedModule = module;
  return module;
}

/**
 * Synchronously return the already-loaded WASM module, or `null` if it has
 * not been loaded yet. Used by the synchronous `WitnessVerifier` methods.
 */
export function getLoadedModule(): WitnessCoreModule | null {
  return cachedModule;
}
