// `@witness/sdk` public entry point.
//
// Re-exports the client surface, error hierarchy, WebSocket subscription, the
// generated wire types, and the local verifier (`WitnessVerifier`) plus the
// protocol v2 signature-list decoder.

export { WitnessClient } from './client.js';
export type { PollConfig } from './client.js';

export {
  WitnessError,
  TransportError,
  TimeoutError,
  AbortError,
  HttpStatusError,
  NotFoundError,
  JobFailedError,
  ConfirmationTimeoutError,
  DecodeError,
  ResponseMismatchError,
  VerificationError,
  AuthRequiredError,
} from './errors.js';
export type { WitnessErrorCode, VerificationFailureReason } from './errors.js';

export {
  U64_MAX,
  parseWitnessJson,
  stringifyWitnessJson,
  canonicalizeWitnessJson,
  formatU64,
  toBigIntU64,
} from './json.js';

export { subscribeEvents } from './ws.js';
export type { SubscribeOptions, EventsSubscription } from './ws.js';

export {
  WitnessVerifier, verifyForHash, verifyKeyHistory, verifyProofBundle,
  decodeAttestationSignatures, decodeHex,
} from './verify/index.js';
export type { DecodedAttestationSignatures, VerifiedKeyHistory } from './verify/index.js';

export { loadWitnessCore } from './wasm/loader.js';
export type { WitnessCoreModule, WasmResult } from './wasm/loader.js';

export * from './types.generated.js';
