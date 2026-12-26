# Reproduce the Pedersen generator

Run `npm ci --ignore-scripts` and `npm test` in this directory. The lockfile
pins the reference implementation and its package integrity. Node is needed
only for vector regeneration, not for native execution.

Section 4.4 uses RFC 9380 `secp256k1_XMD:SHA-256_SSWU_RO_` with an empty
message and application DST
`OASIS-PEDERSEN-H-v3-with-secp256k1_XMD:SHA-256_SSWU_RO_` encoded as UTF-8.
The compressed SEC1 H is
`026031b16f3c7e6ce3fea0cb21025766198387e03f950bdeafb4a9284f45f24416`.
For unit scalars, G + H is
`02f4c20f3bfe919b0a00e9591b785d0024b3b1f7c51318ba67ffaab606623873fe`.
Native RELIC and secondary OpenSSL code pin these bytes; this script derives
them using the separate Noble implementation instead of reading C constants.

This changes the commitment generator relative to historical cloud binaries.
Do not mix peers or journals from different revisions, or relabel historical
measurements as results from the new source. Public workload statement mapping
is separate from this Pedersen derivation and has not changed.
