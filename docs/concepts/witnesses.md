# Signing servers

Older documentation calls these "witnesses"; the config key keeps that spelling
because `network.json` is frozen configuration surface. The role is **signer**.

## Role

A signing server is a separately operated service. It holds one Ed25519 private
key and exposes:

- `POST /v1/sign` for authenticated signing;
- `GET /v1/info` for its ID, public key, and network ID; and
- `GET /health` for liveness.

The gateway sends the same attestation to the configured signers in parallel. A
valid response identifies the signer and carries its signature. The gateway
checks the signer ID, signature scheme, public key, and signature before it
counts the response. The counting rules are defined once in
[Co-signatures and the required signer count](threshold-signatures.md).

Signing requests require a bearer token, compared in constant time. The node
also applies a per-IP signing rate limit (60 requests per minute in the current
server), checks clock skew, and requires the configured network ID. Current and
previous signing tokens can overlap during rotation. Private key material and
tokens are operational secrets in the node configuration; configuration cleanup
zeroizes key material and tokens.

## Implemented behavior

Signers are signers, not consensus participants. They do not vote on a global
state, exchange proposals, or decide which timestamp wins. The gateway gathers
their independent signatures and applies the configured required signer count.

The node uses Ed25519. Signers sign independently and the gateway collects their
signatures into a counted multi-signature while retaining each signer ID.

## Assumptions

The public keys in the verification configuration correspond to the intended
signing operators, private keys are generated with a secure random source, and
bearer tokens are high-entropy and kept private. "Independent" is an operator
and deployment assumption, not something the protocol proves.

## Non-goals

Signing servers do not see the submitted document content: the signing request
contains the attestation and its hash only. They do not provide anonymity for
the network connection, and a compromised gateway or operator can still observe
request metadata.

## TODO — maintainer review

Clarify the recommended physical and administrative separation of signing
servers, and decide whether the `witnesses` config key should ever be aliased
(it is frozen for v0.9).
