// Protocol v2 local verification. All cryptographic checks use witness-core.
import { VerificationError, type VerificationFailureReason } from '../errors.js';
import { toHex } from '../decode.js';
import type {
  Attestation, KeyHistory, LogConsistencyProof, LogInclusionProof, NetworkVerificationConfig,
  ProofBundle, ProofBundleVerification, ReceiptVerification, SignedAttestation, U64,
  WitnessPolicy, VerifiedCheckpoint,
} from '../types.generated.js';
import type { WitnessClient } from '../client.js';
import { stringifyWitnessJson } from '../json.js';
import {
  getLoadedModule, loadWitnessCore, type VerifiedKeyHistory, type WasmResult,
} from '../wasm/loader.js';

export { decodeAttestationSignatures, decodeHex } from '../decode.js';
export type { DecodedAttestationSignatures } from '../decode.js';
export type { VerifiedKeyHistory } from '../wasm/loader.js';

function core() {
  const module = getLoadedModule();
  if (!module) throw new Error('Await loadWitnessCore() or WitnessVerifier.create() before verifying');
  return module;
}

function unwrap<T>(result: WasmResult<T>): T {
  if ('err' in result) {
    throw new VerificationError(result.err.reason as VerificationFailureReason, result.err.message);
  }
  return result.ok;
}

const json = stringifyWitnessJson;

function checkHash(signed: SignedAttestation, expectedHash: Uint8Array | string): void {
  const expectedHex = typeof expectedHash === 'string' ? expectedHash : toHex(expectedHash);
  if (expectedHex.length !== 64 || /[^0-9a-f]/i.test(expectedHex)) {
    throw new TypeError('expected a 32-byte hash or a 64-character hexadecimal hash');
  }
  const signedHash = signed?.attestation?.hash;
  if (typeof signedHash !== 'string' || signedHash.toLowerCase() !== expectedHex.toLowerCase()) {
    throw new VerificationError('hash-mismatch', 'signed attestation does not match the expected hash');
  }
}

/** Bind the expected digest before verifying a receipt against a single pinned epoch. */
export function verifyForHash(
  signed: SignedAttestation,
  expectedHash: Uint8Array | string,
  pin: NetworkVerificationConfig,
): ReceiptVerification {
  checkHash(signed, expectedHash);
  return unwrap(core().verifySignedAttestation(json(signed), json(pin)));
}

/** Authenticate the supplied key history against an independently pinned config. */
export function verifyKeyHistory(history: KeyHistory, pin: NetworkVerificationConfig): VerifiedKeyHistory {
  return unwrap(core().verifyKeyHistory(json(history), json(pin)));
}

/** Verify the receipt and all supplied inclusion evidence against a pinned key history. */
export function verifyProofBundle(
  bundle: ProofBundle,
  history: KeyHistory,
  pin: NetworkVerificationConfig,
  now: U64,
  policy?: WitnessPolicy,
): ProofBundleVerification {
  return unwrap(core().verifyProofBundle(json(bundle), json({history, pin, now, policy})));
}

/** Local verifier using a caller-supplied pin and optionally a key history. */
export class WitnessVerifier {
  constructor(
    private readonly network: NetworkVerificationConfig,
    private readonly history?: KeyHistory,
  ) {}

  static async create(network: NetworkVerificationConfig, history?: KeyHistory): Promise<WitnessVerifier> {
    await loadWitnessCore();
    if (history) verifyKeyHistory(history, network);
    return new WitnessVerifier(network, history);
  }

  /** Explicitly trust the gateway's current config. Prefer an independent pin. */
  static async fetch(client: WitnessClient): Promise<WitnessVerifier> {
    return WitnessVerifier.create(await client.network(), await client.keyHistory());
  }

  networkConfig(): NetworkVerificationConfig {
    return this.network;
  }

  verifyKeyHistory(history: KeyHistory): VerifiedKeyHistory {
    return verifyKeyHistory(history, this.network);
  }

  verifyAttestation(signed: SignedAttestation): ReceiptVerification {
    if (this.history) {
      return unwrap(core().verifyReceiptWithHistory(json(signed), json(this.history), json(this.network)));
    }
    return unwrap(core().verifySignedAttestation(json(signed), json(this.network)));
  }

  verifyForHash(signed: SignedAttestation, expectedHash: Uint8Array | string): ReceiptVerification {
    checkHash(signed, expectedHash);
    return this.verifyAttestation(signed);
  }

  verifyBundle(bundle: ProofBundle, now: U64, policy?: WitnessPolicy): ProofBundleVerification {
    return verifyProofBundle(bundle, this.history ?? { genesis: this.network, transitions: [] }, this.network, now, policy);
  }

  private checkpointRequest(now: U64, policy?: WitnessPolicy): string {
    return json({history: this.history ?? {genesis: this.network, transitions: []}, pin: this.network, now, policy});
  }

  verifyCheckpoint(note: string, now: U64, policy?: WitnessPolicy): VerifiedCheckpoint {
    return unwrap(core().verifyCheckpoint(json(note), this.checkpointRequest(now, policy)));
  }

  verifyConsistency(proof: LogConsistencyProof, now: U64, policy?: WitnessPolicy): void {
    unwrap(core().verifyLogConsistency(json(proof), this.checkpointRequest(now, policy)));
  }

  /** Authenticate inclusion of the full receipt record; does not verify receipt signatures. */
  verifyLogInclusion(proof: LogInclusionProof, receipt: Attestation | SignedAttestation, now: U64, policy?: WitnessPolicy): VerifiedCheckpoint {
    const attestation = 'attestation' in receipt ? receipt.attestation : receipt;
    return unwrap(core().verifyLogInclusion(json(proof), json(attestation), this.checkpointRequest(now, policy)));
  }
}
