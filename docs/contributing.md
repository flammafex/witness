# Contributing documentation

The repository's contribution policy is maintained in the root
`CONTRIBUTING.md` file. Read that file before opening a change;
it contains the crate boundaries, required Rust checks, security-sensitive areas,
gateway admission, deployment guidance, and documentation expectations.

## Documentation changes

Use the root policy for contribution workflow and validation. In particular,
keep public behavior documented in the appropriate user, production, security,
release, or changelog document. Keep claims about privacy, trust, and supported
operations consistent with the [threat model](threat-model.md).

The documentation in this directory is grouped as follows:

- [Guides](guides/index.md) describe supported user and operator workflows.
- [Prior art](prior-art/index.md) gives cautious context about adjacent systems.
- [Migration to v0.9](migration-0.9.md) records the terminology, removed
  surfaces, and frozen wire contract for downstream consumers.

The root `CONTRIBUTING.md` remains authoritative if this page and it ever
disagree.
