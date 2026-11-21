// §3.5 discriminating decoder for `AttestationSignatures`.
//
// The union is discriminated by key presence (matching `witness-core`'s
// explicit decoder in `signature_scheme.rs`):
//
// - a `signatures` array ⇒ Ed25519 MultiSig
// - legacy aggregate keys (`signature`/`signers`), partial shapes, or neither
//   ⇒ `DecodeError`
//
// This is stricter than implicit JSON-schema union coercion and is the same
// rule the WASM verifier enforces when deserializing a `SignedAttestation`.
//
// Hex handling follows spec §3.4: decoders accept mixed-case hex and reject
// odd-length strings and non-hexadecimal characters (matching `hex::decode`);
// all emitters produce lowercase.

import { DecodeError } from './errors.js';
import { parseWitnessJson } from './json.js';

/** A single decoded multi-sig entry (signature as raw bytes). */
export interface DecodedWitnessSignature {
  witness_id: string;
  signature: Uint8Array;
}

/** The discriminated result of decoding an `AttestationSignatures` payload. */
export type DecodedAttestationSignatures =
  | { kind: 'multisig'; signatures: DecodedWitnessSignature[] };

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
  return { witness_id: v.witness_id, signature: decodeHex(v.signature) };
}

/**
 * Decode an `AttestationSignatures` JSON payload per spec §3.5.
 *
 * Throws `DecodeError` for ambiguous, partial, or malformed payloads.
 */
export function decodeAttestationSignatures(json: string): DecodedAttestationSignatures {
  const obj = parseWitnessJson<unknown>(json);
  if (!isRecord(obj)) {
    throw new DecodeError('ambiguous or malformed attestation signatures');
  }

  const hasSignatures = 'signatures' in obj;
  if (hasSignatures && !('signature' in obj) && !('signers' in obj)) {
    if (!Array.isArray(obj.signatures)) {
      throw new DecodeError('ambiguous or malformed attestation signatures');
    }
    return { kind: 'multisig', signatures: obj.signatures.map(decodeWitnessSignature) };
  }

  // Ambiguous (both shapes' keys), partial, or neither shape.
  throw new DecodeError('ambiguous or malformed attestation signatures');
}
