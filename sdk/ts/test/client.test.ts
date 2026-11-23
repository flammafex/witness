import { describe, it, expect, vi } from 'vitest';
import { WitnessClient } from '../src/client';
import {
  AbortError,
  ConfirmationTimeoutError,
  DecodeError,
  JobFailedError,
  NotFoundError,
} from '../src/errors';
import { mockFetch, HASH_32, HASH_HEX } from './helpers';
import type { AttestationJobResponse } from '../src/types.generated';
import { ResponseMismatchError } from '../src/index';
import { stringifyWitnessJson, U64_MAX } from '../src/json';

const pendingJob = (over: Partial<AttestationJobResponse> = {}): AttestationJobResponse => ({
  attestation: {
    hash: HASH_HEX,
    timestamp: 1,
    network_id: 'net',
    sequence: 1,
    key_epoch: 1,
  },
  status: 'pending',
  attempts: 1,
  ...over,
});

const confirmedJob = (attestation = pendingJob().attestation): AttestationJobResponse =>
  pendingJob({
    attestation,
    status: 'confirmed',
    signed_attestation: {
      attestation: { ...attestation },
      signatures: [],
    },
  });

describe('WitnessClient', () => {
  it('createAttestation posts only the hex hash', async () => {
    let captured: { url: string; body: unknown } | undefined;
    const fetchImpl = mockFetch({
      '/v1/attestations': async (req) => {
        captured = { url: req.url, body: await req.json() };
        return Response.json(confirmedJob(), { status: 200 });
      },
    });
    const client = new WitnessClient({ gatewayUrl: 'http://gw', fetch: fetchImpl });

    const job = await client.createAttestation(HASH_32);

    expect(job.status).toBe('confirmed');
    expect(captured?.url).toBe('http://gw/v1/attestations');
    expect(captured?.body).toEqual({ hash: HASH_HEX });
  });

  it('createAttestation never sends legacy request fields', async () => {
    let body: unknown;
    const fetchImpl = mockFetch({
      '/v1/attestations': async (req) => {
        body = await req.json();
        return Response.json(pendingJob(), { status: 200 });
      },
    });
    const client = new WitnessClient({ gatewayUrl: 'http://gw', fetch: fetchImpl });
    await client.createAttestation(HASH_32);
    expect(body).toEqual({ hash: HASH_HEX });
  });

  it('createAttestation rejects a non-32-byte hash', async () => {
    const client = new WitnessClient({ gatewayUrl: 'http://gw', fetch: mockFetch({}) });
    await expect(client.createAttestation(new Uint8Array(4))).rejects.toThrow(TypeError);
  });

  it('getAttestation fetches the job for a hash', async () => {
    const fetchImpl = mockFetch({
      [`/v1/attestations/${HASH_HEX}`]: () => Response.json(confirmedJob(), { status: 200 }),
    });
    const client = new WitnessClient({ gatewayUrl: 'http://gw', fetch: fetchImpl });
    const job = await client.getAttestation(HASH_32);
    expect(job.status).toBe('confirmed');
  });

  describe.each(['getAttestation', 'waitForConfirmation'] as const)('%s response binding', (method) => {
    function clientFor(job: AttestationJobResponse): WitnessClient {
      return new WitnessClient({
        gatewayUrl: 'http://gw',
        fetch: mockFetch({
          [`/v1/attestations/${HASH_HEX}`]: () => new Response(stringifyWitnessJson(job)),
        }),
      });
    }

    it('accepts matching tuples with exact u64 values and equivalent hex casing', async () => {
      const job = confirmedJob({ ...pendingJob().attestation, sequence: U64_MAX });
      job.signed_attestation!.attestation.hash = HASH_HEX.toUpperCase();
      await expect(clientFor(job)[method](HASH_32)).resolves.toEqual(
        method === 'getAttestation' ? job : job.signed_attestation,
      );
    });

    it('rejects an internally matching job and receipt for the wrong hash', async () => {
      const job = confirmedJob({ ...pendingJob().attestation, hash: '00'.repeat(32) });
      await expect(clientFor(job)[method](HASH_32)).rejects.toBeInstanceOf(ResponseMismatchError);
    });

    it.each([
      ['hash', { hash: '00'.repeat(32) }],
      ['timestamp', { timestamp: 2 }],
      ['network', { network_id: 'other-net' }],
      ['sequence', { sequence: 9_007_199_254_740_993n }],
      ['epoch', { key_epoch: 2 }],
    ] as const)('rejects a signed attestation with a different %s', async (_field, changed) => {
      const job = confirmedJob({ ...pendingJob().attestation, sequence: 9_007_199_254_740_992n });
      const signed = job.signed_attestation!;
      signed.attestation = { ...signed.attestation, ...changed };
      await expect(clientFor(job)[method](HASH_32)).rejects.toBeInstanceOf(ResponseMismatchError);
    });
  });

  it('waitForConfirmation resolves on pending -> confirmed', async () => {
    let calls = 0;
    const fetchImpl = mockFetch({
      [`/v1/attestations/${HASH_HEX}`]: () => {
        calls += 1;
        return Response.json(calls === 1 ? pendingJob() : confirmedJob(), { status: 200 });
      },
    });
    const client = new WitnessClient({ gatewayUrl: 'http://gw', fetch: fetchImpl });
    const signed = await client.waitForConfirmation(HASH_32, { intervalMs: 5, timeoutMs: 1000 });
    expect(signed.attestation.hash).toBe(HASH_HEX);
    expect(calls).toBe(2);
  });

  it('waitForConfirmation keeps polling the hash supplied at the start', async () => {
    const hash = new Uint8Array(HASH_32);
    let calls = 0;
    const fetchImpl = mockFetch({
      [`/v1/attestations/${HASH_HEX}`]: () => {
        if (++calls === 1) {
          hash.fill(0);
          return Response.json(pendingJob());
        }
        return Response.json(confirmedJob());
      },
    });
    const client = new WitnessClient({ gatewayUrl: 'http://gw', fetch: fetchImpl });
    await expect(client.waitForConfirmation(hash, { intervalMs: 5, timeoutMs: 1000 }))
      .resolves.toEqual(confirmedJob().signed_attestation);
  });

  it('waitForConfirmation throws JobFailedError on failed', async () => {
    const fetchImpl = mockFetch({
      [`/v1/attestations/${HASH_HEX}`]: () =>
        Response.json(pendingJob({ status: 'failed', attempts: 3, last_error: 'boom' }), {
          status: 200,
        }),
    });
    const client = new WitnessClient({ gatewayUrl: 'http://gw', fetch: fetchImpl });
    await expect(client.waitForConfirmation(HASH_32, { intervalMs: 5, timeoutMs: 1000 })).rejects.toBeInstanceOf(
      JobFailedError,
    );
  });

  it('waitForConfirmation throws ConfirmationTimeoutError on timeout', async () => {
    const fetchImpl = mockFetch({
      [`/v1/attestations/${HASH_HEX}`]: () => Response.json(pendingJob(), { status: 200 }),
    });
    const client = new WitnessClient({ gatewayUrl: 'http://gw', fetch: fetchImpl });
    await expect(
      client.waitForConfirmation(HASH_32, { intervalMs: 5, timeoutMs: 30 }),
    ).rejects.toBeInstanceOf(ConfirmationTimeoutError);
  });

  it('waitForConfirmation deadline covers a hanging response body', async () => {
    const response = {
      ok: true,
      status: 200,
      text: () => new Promise<string>(() => {}),
    } as Response;
    const fetchImpl = vi.fn(async () => response) as unknown as typeof fetch;
    const client = new WitnessClient({ gatewayUrl: 'http://gw', fetch: fetchImpl });

    await expect(
      client.waitForConfirmation(HASH_32, { intervalMs: 1, timeoutMs: 20 }),
    ).rejects.toBeInstanceOf(ConfirmationTimeoutError);
  });

  it('waitForConfirmation throws DecodeError on confirmed without signed_attestation', async () => {
    const fetchImpl = mockFetch({
      [`/v1/attestations/${HASH_HEX}`]: () =>
        Response.json(pendingJob({ status: 'confirmed' }), { status: 200 }),
    });
    const client = new WitnessClient({ gatewayUrl: 'http://gw', fetch: fetchImpl });
    await expect(
      client.waitForConfirmation(HASH_32, { intervalMs: 5, timeoutMs: 1000 }),
    ).rejects.toBeInstanceOf(DecodeError);
  });

  it('waitForConfirmation aborts on signal', async () => {
    const controller = new AbortController();
    const fetchImpl = mockFetch({
      [`/v1/attestations/${HASH_HEX}`]: () => Response.json(pendingJob(), { status: 200 }),
    });
    const client = new WitnessClient({ gatewayUrl: 'http://gw', fetch: fetchImpl });
    const p = client.waitForConfirmation(HASH_32, {
      intervalMs: 1000,
      timeoutMs: 60_000,
      signal: controller.signal,
    });
    setTimeout(() => controller.abort(), 10);
    await expect(p).rejects.toBeInstanceOf(AbortError);
  });

  it('bundle throws NotFoundError on 404', async () => {
    const fetchImpl = mockFetch({
      [`/v1/bundle/${HASH_HEX}`]: () => new Response('unknown', { status: 404 }),
    });
    const client = new WitnessClient({ gatewayUrl: 'http://gw', fetch: fetchImpl });
    await expect(client.bundle(HASH_32)).rejects.toBeInstanceOf(NotFoundError);
  });

  it('bundle binds the returned receipt hash', async () => {
    const bundle = { signed_attestation: confirmedJob().signed_attestation! };
    let response = bundle;
    const fetchImpl = mockFetch({
      [`/v1/bundle/${HASH_HEX}`]: () => Response.json(response),
    });
    const client = new WitnessClient({ gatewayUrl: 'http://gw', fetch: fetchImpl });
    await expect(client.bundle(HASH_32)).resolves.toEqual(bundle);
    response = { signed_attestation: confirmedJob({
      ...pendingJob().attestation, hash: 'aa'.repeat(32),
    }).signed_attestation! };
    await expect(client.bundle(HASH_32)).rejects.toBeInstanceOf(ResponseMismatchError);
  });

  it('network fetches from the configured gateway', async () => {
    const fetchImpl = mockFetch({
      '/v1/network': () =>
        Response.json({ id: 'net', threshold: 1, witnesses: [] }, { status: 200 }),
    });
    const client = new WitnessClient({ gatewayUrl: 'http://gw', fetch: fetchImpl });
    const cfg = await client.network();
    expect(cfg.id).toBe('net');
  });

  it('keyHistory fetches unverified key history', async () => {
    const history = { genesis: { id: 'net', key_epoch: 2, threshold: 1, witnesses: [] }, transitions: [] };
    const fetchImpl = mockFetch({
      '/v1/key-history': () => Response.json(history),
    });
    const client = new WitnessClient({ gatewayUrl: 'http://gw', fetch: fetchImpl });
    await expect(client.keyHistory()).resolves.toEqual(history);
  });

  it('verifyRemote posts to /v1/verify', async () => {
    let captured: { url: string; body: unknown } | undefined;
    const fetchImpl = mockFetch({
      '/v1/verify': async (req) => {
        captured = { url: req.url, body: await req.json() };
        return Response.json(
          { valid: true, verified_signatures: 1, required_signatures: 1, signed_at_latest: 109, message: 'ok' },
          { status: 200 },
        );
      },
    });
    const client = new WitnessClient({ gatewayUrl: 'http://gw', fetch: fetchImpl });
    const signed = confirmedJob().signed_attestation!;
    const res = await client.verifyRemote(signed);
    expect(res.valid).toBe(true);
    expect(res.signed_at_latest).toBe(109);
    expect(captured?.url).toBe('http://gw/v1/verify');
    expect(captured?.body).toEqual({ attestation: signed });
  });

  it('formats exact u64 log query values and rejects unsafe numbers', async () => {
    let requested = '';
    const fetchImpl = mockFetch({
      [`/v1/log/checkpoint/${U64_MAX}`]: (request) => {
        requested = request.url;
        return new Response('{}', { status: 200 });
      },
    });
    const client = new WitnessClient({ gatewayUrl: 'http://gw', fetch: fetchImpl });

    await client.checkpointAtSize(U64_MAX);
    expect(requested).toBe(`http://gw/v1/log/checkpoint/${U64_MAX}`);
    await expect(client.checkpointAtSize(Number.MAX_SAFE_INTEGER + 1)).rejects.toThrow(TypeError);
  });

  it('maps non-2xx to HttpStatusError and 404-on-read to NotFoundError', async () => {
    const fetchImpl = mockFetch({
      '/v1/config': () => new Response('nope', { status: 500 }),
      '/v1/log/checkpoint': () => new Response('gone', { status: 404 }),
    });
    const client = new WitnessClient({ gatewayUrl: 'http://gw', fetch: fetchImpl });
    await expect(client.publicConfig()).rejects.toMatchObject({ code: 'http', status: 500 });
    await expect(client.checkpoint()).rejects.toBeInstanceOf(NotFoundError);
  });

  it('maps transport failures to TransportError', async () => {
    const fetchImpl = vi.fn(async () => {
      throw new Error('ECONNREFUSED');
    }) as unknown as typeof fetch;
    const client = new WitnessClient({ gatewayUrl: 'http://gw', fetch: fetchImpl });
    await expect(client.health()).rejects.toMatchObject({ code: 'transport' });
  });
});
