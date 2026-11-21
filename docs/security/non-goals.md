# Non-goals

Witness does not currently provide:

- proof of content authorship or ownership;
- global ordering across independent Witness networks;
- consensus, finality, or Byzantine fault tolerance beyond the configured
  required signer count;
- content confidentiality if clients upload content elsewhere or include
  identifying metadata;
- anonymity against an operator that correlates IP addresses, timing,
  User-Agent strings, application identifiers, or reverse-proxy logs;
- protection from timestamp spam beyond configured admission controls;
- tamper-evident operator logs outside the signed tree-head/proof model;
- durability borrowed from third-party systems: anchor providers and federation
  cross-anchoring were removed in v0.9; or
- RFC 3161 token interoperability (an RFC 3161 bridge is roadmap, not shipped).

Counted multi-signatures are not a substitute for independent operators,
protected keys, correct client verification, TLS, authentication, or
operational backups.
