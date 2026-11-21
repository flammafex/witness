import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { LogInclusionProofResponse, U64 } from '../src/types.generated';
import type { WasmResult } from '../src/wasm/loader';
import { VerificationError } from '../src/errors';

const { verifySignedTreeHead, verifyInclusionPathOnly } = vi.hoisted(() => ({
  verifySignedTreeHead: vi.fn((): WasmResult<number> => ({ ok: 1 })),
  verifyInclusionPathOnly: vi.fn((leafHex: string) => ({ ok: leafHex === '00'.repeat(32) })),
}));

vi.mock('../src/wasm/loader', () => ({
  getLoadedModule: () => ({ verifySignedTreeHead, verifyInclusionPathOnly }),
}));

import { WitnessVerifier } from '../src/verify/index';

const HASH = '00'.repeat(32);

function makeProof(proofTreeSize: U64, sthTreeSize: U64): LogInclusionProofResponse {
  return {
    audit_path: [],
    leaf_index: 0,
    tree_size: proofTreeSize,
    sth: {
      tree_head: {
        network_id: 'net',
        root_hash: HASH,
        timestamp: 1,
        tree_size: sthTreeSize,
      },
      signed_attestation: {
        attestation: {
          hash: HASH,
          network_id: 'net',
          sequence: 1,
          timestamp: 1,
        },
        signatures: { signatures: [] },
      },
    },
  };
}

function verifier(): WitnessVerifier {
  return new WitnessVerifier({ id: 'net', threshold: 1, witnesses: [] });
}

describe('WitnessVerifier.verifyLogInclusion', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('accepts equivalent safe-number and bigint tree sizes', () => {
    expect(() => verifier().verifyLogInclusion(makeProof(1, 1n), HASH)).not.toThrow();
    expect(() => verifier().verifyLogInclusion(makeProof(1n, 1), HASH)).not.toThrow();
  });

  it('still rejects mismatches and invalid u64 values', () => {
    expect(() => verifier().verifyLogInclusion(makeProof(1, 2n), HASH)).toThrow(
      VerificationError,
    );
    expect(() => verifier().verifyLogInclusion(makeProof(-1 as U64, 1), HASH)).toThrow(TypeError);
    expect(() =>
      verifier().verifyLogInclusion(makeProof(1, 18_446_744_073_709_551_616n), HASH),
    ).toThrow(TypeError);
    expect(verifyInclusionPathOnly).not.toHaveBeenCalled();
  });

  it('rejects an unauthenticated STH even when the leaf and path would verify', () => {
    verifySignedTreeHead.mockReturnValueOnce({
      err: { reason: 'bad-signature', message: 'invalid STH signature' },
    });
    expect(() => verifier().verifyLogInclusion(makeProof(1, 1), HASH)).toThrow(VerificationError);
    expect(verifyInclusionPathOnly).not.toHaveBeenCalled();
  });

  it('checks the path against the supplied leaf, not a value from the response', () => {
    const otherLeaf = '01'.repeat(32);
    expect(() => verifier().verifyLogInclusion(makeProof(1, 1), otherLeaf)).toThrow(VerificationError);
    expect(verifyInclusionPathOnly).toHaveBeenCalledWith(otherLeaf, 0, 1, '[]', HASH);
  });
});
