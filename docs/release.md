# Release packaging

Pushing an annotated `v*` tag triggers `.forgejo/workflows/release.yml`.
Forgejo publishes a native x86_64 Linux archive (for example,
`witness-v0.10.0-x86_64-linux-gnu.tar.gz`) with `SHA256SUMS`. The GitHub
mirror carries git tags and commits, not the Forgejo release assets.

The archive includes `bin/witness-node`, `bin/witness-gateway`,
`bin/witness`, and `bin/witness-auditor`, plus configs, docs, examples,
and project documentation. Check the archive before installation:

```bash
sha256sum -c SHA256SUMS
```

Binary archives are checksummed, not signed.

## Container images

`.forgejo/workflows/docker.yml` builds `linux/amd64` images on pushes to
`main`:

```text
git.carpocratian.org/sibyl/witness-node:<tag>
git.carpocratian.org/sibyl/witness-gateway:<tag>
```

Pin a reviewed version tag or digest rather than `latest`. The workflow
builds with provenance and SBOM attestations. When signing is configured
with `COSIGN_PRIVATE_KEY`, verify image signatures before deployment
and record the image digest in deployment manifests.

## Protocol and SDK compatibility

Release 0.10 implements [protocol v2](architecture/protocol-v2.md) even
though the HTTP URLs still start with `/v1`. Use 0.10 gateway, signers,
verifiers, and SDKs together. Do not reuse a v1 database or expect a v2
verifier to accept v1 receipts or checkpoints; follow the
[v0.10 migration guide](migration-0.10.md).

Protocol changes affect the Rust client (`witness-client`) and the
TypeScript client (`@witness/sdk`). The TypeScript verifier ships a WASM
build of `witness-core`, not a separate implementation of the signing
format. JSON handling preserves exact Rust `u64` values with
`number | bigint`. Regenerate types, golden vectors, and WASM whenever
their sources change. Breaking changes in this pre-1.0 project require
a minor version bump.

## Pre-tag checklist

- Update workspace and SDK versions, lockfiles, and `CHANGELOG.md`.
- Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo test --workspace`, and `cargo build --release --workspace`.
- Run `./scripts/check-generated-drift.sh` from the repository root.
- Exercise the example network: `setup.sh`, `start.sh`, `demo.sh`, and
  `stop.sh` in `examples/`. Smoke-test Docker if deployment assets changed.
- Check the release archive for secrets and generated local state.

## TypeScript publication

From `sdk/ts/`, run the release checks before publishing:

```sh
npm install
npm run build
npm test
npm run typecheck
npm run check:generated
npm pack --dry-run
```

Review the package list for secrets, unwanted local files, or missing WASM.
Publish with `npm publish --access public` only after review. SDK publication
is not a security audit.
