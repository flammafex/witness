// Protocol v2 signature-list and hex decoding. Verification is done in WASM.

import { DecodeError } from './errors.js';
import { parseWitnessJson, toBigIntU64 } from './json.js';
import type { U64 } from './types.generated.js';

/** A single decoded multi-sig entry (signature as raw bytes). */
export interface DecodedWitnessSignature {
  witness_id: string;
  signed_at: U64;
  signature: Uint8Array;
}

export type DecodedAttestationSignatures = DecodedWitnessSignature[];

function hexVal(c: number): number {
  if (c >= 0x30 && c <= 0x39) return c - 0x30; // 0-9
  if (c >= 0x41 && c <= 0x46) return c - 0x41 + 10; // A-F
  if (c >= 0x61 && c <= 0x66) return c - 0x61 + 10; // a-f
  return -1; // any non-hex char
}

/** Encode bytes as lowercase hex. */
export function toHex(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

/** Decode mixed-case hex; rejects odd-length and non-hex characters. */
export function decodeHex(s: string): Uint8Array {
  if (s.length % 2 !== 0) {
    throw new DecodeError(`invalid hex: odd length ${s.length}`);
  }
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < s.length; i += 2) {
    const hi = hexVal(s.charCodeAt(i));
    const lo = hexVal(s.charCodeAt(i + 1));
    if (hi < 0 || lo < 0) {
      throw new DecodeError('invalid hex: non-hexadecimal character');
    }
    out[i / 2] = (hi << 4) | lo;
  }
  return out;
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function decodeWitnessSignature(v: unknown): DecodedWitnessSignature {
  if (!isRecord(v)) {
    throw new DecodeError('ambiguous or malformed attestation signatures');
  }
  if (typeof v.witness_id !== 'string' || typeof v.signature !== 'string') {
    throw new DecodeError('ambiguous or malformed attestation signatures');
  }
  if (typeof v.signed_at !== 'number' && typeof v.signed_at !== 'bigint') {
    throw new DecodeError('missing or malformed signed_at');
  }
  try {
    toBigIntU64(v.signed_at, 'signed_at');
  } catch {
    throw new DecodeError('malformed signed_at');
  }
  return { witness_id: v.witness_id, signed_at: v.signed_at, signature: decodeHex(v.signature) };
}

/**
 * Decode a protocol v2 flat signature list from JSON.
 *
 * Throws `DecodeError` for ambiguous, partial, or malformed payloads.
 */
export function decodeAttestationSignatures(json: string): DecodedAttestationSignatures {
  const obj = parseWitnessJson<unknown>(json);
  if (!Array.isArray(obj)) {
    throw new DecodeError('expected an array of witness signatures');
  }
  return obj.map(decodeWitnessSignature);
}
