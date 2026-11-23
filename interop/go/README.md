# Native Go checkpoint interoperability check

Run from this directory:

```sh
GOTOOLCHAIN=local go test -mod=readonly -count=1 -v ./...
```

Requires Go 1.27 or later. Dependencies are pinned in `go.mod` and authenticated
by `go.sum`; no `latest` dependencies or local replacements are used. The first
run requires access to the Go module proxy (or a populated module cache).

The test independently reads `../../sdk/vectors/note.json`, using the actual
`golang.org/x/mod/sumdb/note` parser/verifier and
`filippo.io/torchwood.NewCosignatureVerifier` (the upstream C2SP Ed25519
cosignature implementation, not a local substitute). It checks:

- log signature and all three witness cosignatures;
- verifier names, key IDs, public keys, encoded signature lines, signed
  messages and timestamps;
- rejection of changed body, signature, timestamp, truncated signatures,
  missing note separator and missing final newline;
- ordinary sumdb behavior retaining unknown witness signatures as unverified.

This is a cryptographic/wire-format check, not a test of Witness threshold,
freshness, key-history policy, HTTP protocol, persistence, consistency proofs,
or gateway collection of an independent witness signature.

## Live external-witness check

`live.py` runs a real gateway, Rust signer and unmodified upstream Torchwood
litewitness, each with fresh temporary state and dynamically allocated loopback
ports. It provisions the log using upstream witnessctl, submits a receipt to the
gateway, fetches `/checkpoint`, requires the external cosignature to be attached,
and verifies that exact returned note with both pinned upstream Go verifiers.
With `--with-cli`, it also verifies against the live endpoint using Witness's
`log checkpoint --verify --network-config ... --witness-policy ...` command,
then requires a nonzero exit for an unmatched witness key.

From the repository root:

```sh
cargo +1.99.1 build -p witness-gateway -p witness-node -p witness-cli
export INTEROP_TOOLS="$(mktemp -d)"
GOBIN="$INTEROP_TOOLS" go install filippo.io/torchwood/cmd/litewitness@v0.10.0
GOBIN="$INTEROP_TOOLS" go install filippo.io/torchwood/cmd/witnessctl@v0.10.0
cd interop/go
python3 live.py --with-cli
```

Requires `ssh-agent`, `ssh-keygen`, `ssh-add`, Python 3 and Go 1.27+. The script
creates its own foreground SSH agent and only terminates processes it starts.
SSH-agent socket users run from the private state directory with a relative
`agent.sock` path, avoiding macOS AF_UNIX path limits under long temp paths.
Agent readiness failures include the captured agent log.
The script uses a mode-0700 temporary directory and a private umask. Disposable
keys and state are removed by default, including on failure; `--retain-state`
explicitly keeps them for inspection. Retained state must be removed afterward.
Nothing is written to shared example configs. Free-port selection has the usual
close-before-bind race. Polling is bounded to 20 seconds per readiness step.

Omit `--with-cli` to run only upstream Go verification; the harness reports the
CLI policy check as skipped in that mode. The harness never builds the CLI.

### Hash-only C2SP tiles

Add `--with-tiles` (combinable with `--with-cli`) to verify two growing live
checkpoints and receipt inclusion against both, independently in Go:

```sh
python3 live.py --with-cli --with-tiles
```

The harness independently canonicalizes the known receipt and derives its
domain-separated leaf input, not a value copied from a tile. `cmd/verify-tiles`
authenticates both notes with pinned log/external keys, maps height-8 paths with
Torchwood v0.10.0 `TilePath`/`ParseTilePath`, and uses x/mod v0.40.0
`TileHashReader`, `ProveRecord`/`CheckRecord`, and `ProveTree`/`CheckTree`.
It requires growth and rejects corrupted/truncated tile data and wrong leaf/root.
Only hash tiles are requested; entry coordinates and redirects are rejected.
The small live trees are intentional; this is not a 256-leaf boundary test.
`TestHashOnlyTiles` covers the singleton tile case, including explicit authenticated
leaf reading (a singleton inclusion proof alone needs no tile fetch).

## Recorded result

Native Go tests passed, including rejected mutations. The live harness with
`--with-cli` exited 0: Go accepted the exact externally signed gateway note,
Witness CLI accepted the required external-witness policy, and the unmatched
witness policy exited 1 with “Insufficient signatures: got 0, required 1”.
All harness processes stopped and temporary state was removed.

The live harness with `--with-cli --with-tiles` also exited 0: pinned checkpoints
grew from 1 to 2, independently derived receipt leaf 0 was included in both,
and the Go consistency proof verified. Tampered/truncated tiles and wrong
leaf/root were rejected. Hash requests were `tile/0/000.p/1` and
`tile/0/000.p/2`; no entry bundles were requested. The CLI unmatched-witness
negative case again exited 1. Harness state and owned tool binaries were removed.

Restart persistence and stale-size recovery are not exercised. Broader Rust
workspace and deployment checks are outside this focused check.
