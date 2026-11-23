import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { beforeAll, describe, expect, it } from 'vitest';
import type {
  Attestation, KeyHistory, KeyTransitionBody, LogInclusionProof, NetworkVerificationConfig,
  ProofBundle, WitnessSignature,
} from '../src/types.generated';
import { stringifyWitnessJson as json } from '../src/json';
import { WitnessVerifier } from '../src/verify/index';
import { loadWitnessCore, type WasmResult, type WitnessCoreModule } from '../src/wasm/loader';

let core: WitnessCoreModule;
beforeAll(async () => { core = await loadWitnessCore(); });

function unwrap<T>(result: WasmResult<T>): T {
  if ('err' in result) throw new Error(result.err.message);
  return result.ok;
}

function signer(id: string) {
  const keypair = generateKeyPairSync('ed25519');
  const pubkey = keypair.publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('hex');
  return {
    witness: { id, pubkey },
    noteSignature(body: string, time?: number): string {
      const type = time === undefined ? 1 : 4;
      const keyId = createHash('sha256').update(Buffer.concat([
        Buffer.from(id + '\n'), Buffer.from([type]), Buffer.from(pubkey, 'hex'),
      ])).digest().subarray(0, 4);
      const timestamp = Buffer.alloc(8);
      timestamp.writeBigUInt64BE(BigInt(time ?? 0));
      const message = time === undefined ? body : `cosignature/v1\ntime ${time}\n${body}`;
      const signature = sign(null, Buffer.from(message), keypair.privateKey);
      return `— ${id} ${Buffer.concat(time === undefined ? [keyId, signature] : [keyId, timestamp, signature]).toString('base64')}\n`;
    },
    sign(message: string, time: number): WitnessSignature {
      return {
        witness_id: id,
        signed_at: time,
        signature: sign(null, Buffer.from(message, 'hex'), keypair.privateKey).toString('hex'),
      };
    },
  };
}

function fixture() {
  const old = signer('old');
  const next = signer('next');
  const log = signer('example.org/log');
  const genesis: NetworkVerificationConfig = {
    id: 'test-net', key_epoch: 1, threshold: 1, witnesses: [old.witness],
    log: {origin: log.witness.id, public_key: log.witness.pubkey},
  };
  const current = { ...genesis, key_epoch: 2, witnesses: [next.witness] };
  const attestation: Attestation = {
    hash: '34'.repeat(32), key_epoch: 1, network_id: genesis.id, sequence: 7, timestamp: 100,
  };
  const [receiptMessage, leaf] = unwrap(core.receiptEncoding(json(attestation), 105));
  const signed = { attestation, signatures: [old.sign(receiptMessage, 105)] };
  const treeHead = {
    network_id: genesis.id, key_epoch: 1, tree_size: 1, timestamp: 106,
    root_hash: unwrap(core.merkleTreeHash(json([leaf]))),
  };
  const body = `${genesis.log.origin}\n1\n${Buffer.from(treeHead.root_hash, 'hex').toString('base64')}\n`;
  const checkpoint = body + '\n' + log.noteSignature(body) + old.noteSignature(body, 107);
  const proof: LogInclusionProof = {
    tree_size: 1, leaf_index: 0, audit_path: [],
    checkpoint,
  };
  const history = (compromised: boolean): KeyHistory => {
    const body: KeyTransitionBody = {
      network_id: genesis.id, from_epoch: 1, from_key_set_digest: unwrap(core.keySetDigest(json(genesis))),
      to: { key_epoch: 2, threshold: 1, witnesses: current.witnesses, log_public_key: log.witness.pubkey }, effective_at: 110,
      reason: compromised ? 'compromise' : 'routine',
      final_checkpoint: compromised ? { tree_size: 1, root_hash: treeHead.root_hash } : null,
    };
    const [, message] = unwrap(core.keyTransitionEncoding(json(body), 111));
    return {
      genesis,
      transitions: [{ body, old_signatures: [old.sign(message, 111)], new_signatures: [next.sign(message, 111)] }],
    };
  };
  return { genesis, current, signed, proof, history };
}

describe('protocol v2 proof verification', () => {
  it('binds log inclusion to the exact receipt record and authenticates the checkpoint', () => {
    const { signed, proof, genesis } = fixture();
    const verifier = new WitnessVerifier(genesis);
    expect(() => verifier.verifyLogInclusion(proof, signed, 120)).not.toThrow();
    expect(() => verifier.verifyLogInclusion({ ...proof, tree_size: 1n }, signed.attestation, 120)).not.toThrow();
    expect(() => verifier.verifyLogInclusion({ ...proof, tree_size: 2n }, signed, 120)).toThrow(
      expect.objectContaining({ reason: 'invalid-proof' }),
    );
    expect(() => verifier.verifyLogInclusion(proof, { ...signed.attestation, sequence: 8 }, 120)).toThrow(
      expect.objectContaining({ reason: 'invalid-proof' }),
    );
    expect(() => verifier.verifyLogInclusion({ ...proof, checkpoint: proof.checkpoint.replace(/— old .*\n/, '') }, signed, 120))
      .toThrow();
  });

  it('authenticates an old receipt through a routine transition and rejects bad inclusion', () => {
    const { signed, proof, current, history } = fixture();
    const verifier = new WitnessVerifier(current, history(false));
    expect(verifier.verifyForHash(signed, signed.attestation.hash).signed_at_latest).toBe(105);
    expect(verifier.verifyBundle({ signed_attestation: signed, log_inclusion: proof }, 120)).toMatchObject({
      anchored_by_key_transition: false, existed_no_later_than: 105, log_tree_size: 1,
    });
    expect(() => verifier.verifyBundle({ signed_attestation: signed, log_inclusion: { ...proof, leaf_index: 1 } }, 120))
      .toThrow(expect.objectContaining({ reason: 'invalid-proof' }));
    const wrong = new WitnessVerifier({ ...current, id: 'wrong-net' }, history(false));
    expect(() => wrong.verifyBundle({ signed_attestation: signed }, 120)).toThrow(
      expect.objectContaining({ reason: 'invalid-key-history' }),
    );
  });

  it('requires compromise anchoring and reports the transition time, not the old signer time', () => {
    const { signed, proof, current, history } = fixture();
    const verifier = new WitnessVerifier(current, history(true));
    expect(() => verifier.verifyAttestation(signed)).toThrow(
      expect.objectContaining({ reason: 'epoch-compromised' }),
    );
    const bundle: ProofBundle = { signed_attestation: signed };
    expect(() => verifier.verifyBundle(bundle, 120)).toThrow(expect.objectContaining({ reason: 'epoch-compromised' }));
    // No old checkpoint signatures are needed; the transition authenticates its root.
    bundle.log_inclusion = { ...proof, checkpoint: 'not authenticated' };
    expect(verifier.verifyBundle(bundle, 120)).toMatchObject({
      anchored_by_key_transition: true, existed_no_later_than: 110, receipt: { signed_at_latest: 105 },
    });
    expect(() => verifier.verifyBundle(bundle, 120, {witnesses: [], threshold: 1}))
      .toThrow(expect.objectContaining({reason: 'invalid-witness-policy'}));
  });

  it('fails closed when a witness policy has no checkpoint evidence', () => {
    const {signed, genesis} = fixture();
    expect(() => new WitnessVerifier(genesis).verifyBundle({signed_attestation: signed}, 120, {witnesses: [], threshold: 1}))
      .toThrow(expect.objectContaining({reason: 'invalid-witness-policy'}));
  });
});
