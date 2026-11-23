// Conformance gate (§4.2): runs every golden vector in `sdk/vectors/` against
// the TypeScript implementation (WASM verifier + explicit §3.5 decoder) and
// asserts **100% parity** with the expected accepted/rejected results.
//
// This is the release gate: the package is not releasable until this suite
// passes. The WASM module is the single trust root — no crypto is hand-ported
// to JS.

import { beforeAll, describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { loadWitnessCore, type WitnessCoreModule } from '../src/wasm/loader';
import { decodeAttestationSignatures, decodeHex } from '../src/decode';
import { DecodeError } from '../src/errors';
import type { NetworkVerificationConfig, SignedAttestation } from '../src/types.generated';
import { verifyForHash, WitnessVerifier } from '../src/verify/index';
import { parseWitnessJson, stringifyWitnessJson as json } from '../src/json';

const vectorsDir = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'vectors');

function loadVector(name: string): any {
  return parseWitnessJson(readFileSync(join(vectorsDir, name), 'utf8'));
}

function loadSchema(): any {
  return JSON.parse(
    readFileSync(join(dirname(fileURLToPath(import.meta.url)), '..', 'schema', 'schema.json'), 'utf8'),
  );
}

function hex(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

let core: WitnessCoreModule;

beforeAll(async () => {
  core = await loadWitnessCore();
});

function expectAccept(result: { ok?: unknown; err?: unknown }, label: string): void {
  expect(result, label).toHaveProperty('ok');
}

function expectReject(result: { ok?: unknown; err?: unknown }, label: string): void {
  expect(result, label).toHaveProperty('err');
}

describe('conformance: to_bytes (§4.1.1)', () => {
  it('matches every canonical-byte vector', () => {
    const v = loadVector('to_bytes.json');
    expect(v.version).toBe(5);
    for (const vec of v.vectors) {
      const result = core.attestationToBytes(json(vec.attestation));
      expect(result, `case ${vec.name}`).toMatchObject({ ok: vec.to_bytes_hex });
      expect(core.receiptEncoding(json(vec.attestation), vec.signed_at), vec.name)
        .toMatchObject({ ok: [vec.receipt_message_hex, vec.receipt_leaf_hex] });
    }
  });
});

describe('conformance: ed25519 (§4.1.2)', () => {
  it('matches accepted + rejected cases', () => {
    const v = loadVector('ed25519.json');
    const config = {
      log: v.log,
      id: 'ed25519-net',
      key_epoch: v.key_epoch,
      witnesses: v.witnesses,
      threshold: v.threshold,
      signature_scheme: 'ed25519',
    };
    for (const case_ of v.cases) {
      const signed = {
        attestation: case_.attestation,
        signatures: case_.signatures,
      };
      const result = core.verifySignedAttestation(
        JSON.stringify(signed),
        JSON.stringify(config),
      );
      if (case_.expect === 'accept') {
        expectAccept(result, case_.name);
        expect(result, case_.name).toMatchObject({ ok: { signed_at_latest: 1700000007 } });
      }
      else expectReject(result, case_.name);
    }
  });

  it('verifies signatures only after binding the receipt to the expected hash', () => {
    const v = loadVector('ed25519.json');
    const config: NetworkVerificationConfig = {
      log: v.log,
      id: 'ed25519-net',
      key_epoch: v.key_epoch,
      witnesses: v.witnesses,
      threshold: v.threshold,
      signature_scheme: 'ed25519',
    };
    const valid = v.cases.find((entry: { name: string }) => entry.name === 'valid');
    const signed: SignedAttestation = {
      attestation: valid.attestation,
      signatures: valid.signatures,
    };
    const hash = signed.attestation.hash;
    expect(verifyForHash(signed, decodeHex(hash), config).verified_signatures).toBe(v.threshold);
    expect(new WitnessVerifier(config).verifyForHash(signed, hash.toUpperCase()).verified_signatures).toBe(v.threshold);

    const wrongHash = '00'.repeat(32);
    const unsigned = { ...signed, signatures: [] };
    expect(() => verifyForHash(signed, wrongHash, config)).toThrow(
      expect.objectContaining({ reason: 'hash-mismatch' }),
    );
    expect(() => verifyForHash(unsigned, wrongHash, config)).toThrow(
      expect.objectContaining({ reason: 'hash-mismatch' }),
    );
    expect(() => verifyForHash(unsigned, hash, config)).toThrow(
      expect.objectContaining({ reason: 'sub-threshold' }),
    );
  });
});

describe('conformance: merkle (§4.1.4)', () => {
  it('matches roots, inclusion, consistency for sizes 0..=17', () => {
    const v = loadVector('merkle.json');
    for (const tree of v.trees) {
      const leavesJson = JSON.stringify(tree.leaves);
      const rootResult = core.merkleTreeHash(leavesJson);
      expect(rootResult, `root for size ${tree.size}`).toMatchObject({ ok: tree.root });

      for (const p of tree.inclusion ?? []) {
        const res = core.verifyInclusionPathOnly(
          tree.leaves[p.leaf_index],
          p.leaf_index,
          tree.size,
          JSON.stringify(p.siblings),
          tree.root,
        );
        expect(res, `inclusion idx ${p.leaf_index} size ${tree.size}`).toMatchObject({ ok: true });
      }

      for (const p of tree.consistency ?? []) {
        const oldRoot = core.merkleTreeHash(JSON.stringify(tree.leaves.slice(0, p.first_size)));
        expect(oldRoot).toHaveProperty('ok');
        const res = core.verifyConsistency(
          p.first_size,
          tree.size,
          (oldRoot as { ok: string }).ok,
          tree.root,
          JSON.stringify(p.hashes),
        );
        expect(res, `consistency first ${p.first_size} size ${tree.size}`).toMatchObject({
          ok: true,
        });
      }
    }
  });

  it('rejects tampered/wrong-index/wrong-size/truncated proofs', () => {
    const v = loadVector('merkle.json');
    for (const r of v.rejected) {
      const res = core.verifyInclusionPathOnly(
        r.leaf,
        r.leaf_index,
        r.tree_size,
        JSON.stringify(r.siblings),
        r.root,
      );
      expect(res, `rejected ${r.name}`).toMatchObject({ ok: false });
    }
  });
});

describe('conformance: C2SP checkpoint', () => {
  it('authenticates the golden note and rejects tampering and missing cosignatures', () => {
    const v = loadVector('note.json');
    const request = json({history: {genesis: v.config, transitions: []}, pin: v.config, now: v.now});
    expect(core.verifyCheckpoint(json(v.note), request)).toMatchObject({
      ok: {checkpoint: v.checkpoint, fresh_as_of: v.fresh_as_of, key_epoch: v.config.key_epoch},
    });
    expectReject(core.verifyCheckpoint(json(v.note.replace('\n5\n', '\n6\n')), request), 'tampered body');
    expectReject(core.verifyCheckpoint(json(v.note_text + '\n' + v.log_signature.signature_line), request), 'missing cosignatures');
    expectReject(core.verifyCheckpoint(json({tree_head: v.checkpoint}), request), 'legacy JSON STH');
    const verifier = new WitnessVerifier(v.config);
    const policy = {witnesses: [v.cosignatures[0].vkey], threshold: 1};
    expect(verifier.verifyCheckpoint(v.note, v.now, policy).fresh_as_of).toBe(v.fresh_as_of);
    expect(() => verifier.verifyCheckpoint(v.note.replace(v.cosignatures[0].signature_line, ''), v.now, policy)).toThrow();
    expect(() => verifier.verifyCheckpoint(v.note, v.now, {...policy, threshold: 2})).toThrow();
    expect(() => verifier.verifyCheckpoint(v.note, v.now, {witnesses: ['bad'], threshold: 1})).toThrow();
    expect(() => verifier.verifyCheckpoint(v.note, v.now - 1000)).toThrow();
    expect(() => verifier.verifyCheckpoint(v.note.replace(v.log_signature.signature_line, ''), v.now)).toThrow();
    verifier.verifyConsistency({old_checkpoint: v.note, new_checkpoint: v.note, hashes: []}, v.now, policy);
    expect(() => verifier.verifyConsistency({old_checkpoint: v.note, new_checkpoint: v.note, hashes: ['00'.repeat(32)]}, v.now, policy)).toThrow();
  });
});

describe('conformance: wire (§4.1.6)', () => {
  it('decodes the flat signature list with signer clocks', () => {
    const v = loadVector('wire.json');
    const ms = decodeAttestationSignatures(v.multisig_json);
    expect(ms.map((signature) => signature.signed_at)).toEqual([1700000003, 1700000005]);
  });

  it('rejects malformed signature payloads (TS decoder)', () => {
    const v = loadVector('wire.json');
    for (const m of v.malformed) {
      expect(() => decodeAttestationSignatures(m.json), `malformed ${m.name}`).toThrow(DecodeError);
    }
  });

  it('TS decoder agrees with the WASM (single trust root) decoder', () => {
    const v = loadVector('wire.json');
    expect(core.decodeAttestationSignatures(v.multisig_json)).toHaveProperty('ok');
    expect(() => decodeAttestationSignatures(v.multisig_json)).not.toThrow();
    const legacyAggregate = v.malformed.find((m: { name: string }) => m.name === 'aggregate_only');
    expect(legacyAggregate).toBeDefined();
    expect(core.decodeAttestationSignatures(legacyAggregate!.json)).toHaveProperty('err');
    expect(() => decodeAttestationSignatures(legacyAggregate!.json)).toThrow(DecodeError);
    // Malformed shapes: both decoders reject.
    for (const m of v.malformed) {
      expect(core.decodeAttestationSignatures(m.json), `wasm malformed ${m.name}`).toHaveProperty(
        'err',
      );
    }
  });

  it('matches enum wire values', () => {
    const v = loadVector('wire.json');
    expect(v.enums.signature_scheme.ed25519).toBe('ed25519');
    expect(v.enums.attestation_job_status.pending).toBe('pending');
    expect(v.enums.attestation_job_status.retryable).toBe('retryable');
    expect(v.enums.attestation_job_status.confirmed).toBe('confirmed');
    expect(v.enums.attestation_job_status.failed).toBe('failed');
  });

  it('hex adapters are lowercase hex on the wire', () => {
    const v = loadVector('wire.json');
    const a32 = JSON.parse(v.hex_adapters.array32.json);
    expect(a32.hash).toMatch(/^[0-9a-f]{64}$/);
    const vec = JSON.parse(v.hex_adapters.vec.json);
    expect(vec.signature).toMatch(/^[0-9a-f]+$/);
  });

  it('hex decode accepts mixed-case and rejects odd-length/non-hex', () => {
    const v = loadVector('wire.json');
    const decode = v.hex_adapters.decode;
    for (const a of decode.accept) {
      const decoded = decodeHex(a.input);
      expect(hex(decoded), `accept ${a.name} decoded bytes`).toBe(a.bytes);
      expect(hex(decoded), `accept ${a.name} re-serialization`).toBe(a.reserialize);
    }
    for (const r of decode.reject) {
      expect(() => decodeHex(r.input), `reject ${r.name}`).toThrow(DecodeError);
    }
  });
});

describe('conformance: finalized proof contracts', () => {
  it('rejects legacy freebird_token request payloads in the generated schema', () => {
    const schema = loadSchema();
    const legacyPayload = {
      hash: '00'.repeat(32),
      freebird_token: { token_b64: 'legacy' },
    };

    for (const name of ['CreateAttestationRequest']) {
      const request = schema.definitions[name];
      expect(request.additionalProperties).toBe(false);
      expect(request.properties).not.toHaveProperty('freebird_token');

      const unknownKeys = Object.keys(legacyPayload).filter(
        (key) => !Object.prototype.hasOwnProperty.call(request.properties, key),
      );
      expect(unknownKeys, `${name} legacy payload`).toEqual(['freebird_token']);
    }
  });

  it('requires LogInclusionProof.tree_size and includes epoch-aware proof types', () => {
    const schema = loadSchema();
    const proof = schema.definitions.LogInclusionProof;

    expect(proof.required).toContain('tree_size');
    expect(proof.properties.tree_size).toMatchObject({
      format: 'uint64',
      tsType: 'U64',
      type: 'integer',
    });

    expect(schema.definitions.Attestation.required).toContain('key_epoch');
    expect(schema.definitions.ProofBundle.properties).toHaveProperty('log_inclusion');
    expect(schema.definitions).not.toHaveProperty('VerificationLevel');
  });
});

describe('conformance: key transitions', () => {
  it('matches key set digest and signed transition bytes; authenticates both pins', () => {
    const v = loadVector('key_transition.json');
    expect(core.keySetDigest(json(v.genesis))).toEqual({ ok: v.key_set_digest_hex });
    for (const vec of v.vectors) {
      const transition = vec.transition;
      const history = { genesis: v.genesis, transitions: [transition] };
      const {log_public_key, ...keys} = transition.body.to;
      const next = { ...v.genesis, ...keys, log: {...v.genesis.log, public_key: log_public_key} };
      expect(core.keyTransitionEncoding(json(transition.body), vec.signed_at), vec.name)
        .toEqual({ ok: [vec.to_bytes_hex, vec.key_transition_message_hex] });
      for (const pin of [v.genesis, next]) {
        expect(core.verifyKeyHistory(json(history), json(pin)), vec.name).toMatchObject({
          ok: { current: next, epochs: [
            { config: v.genesis, retirement: { reason: vec.name } },
            { config: next, retirement: null },
          ] },
        });
      }
      const wrongPin = { ...next, time_policy: { max_skew_secs: 1 } };
      expectReject(core.verifyKeyHistory(json(history), json(wrongPin)), 'mismatched pin');
      const invalid = structuredClone(history);
      invalid.transitions[0].new_signatures[0].signed_at += 1;
      expectReject(core.verifyKeyHistory(json(invalid), json(next)), 'bad transition signature');
    }
  });
});
