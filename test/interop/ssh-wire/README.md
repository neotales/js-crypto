# Rust/JavaScript SSH public-certificate interop

This opt-in test checks the legacy two-string X.509 SSH representation against
`neotales/rs-x509` exactly at revision
`8ddc9b082da22f0bcc15a838741e141a5ee94fc5`. Its inline certificate is a public
synthetic fixture. No private key is present or used.

Install Node.js 26, Rust 1.100.0, and Cargo; run `npm ci` first so Node can load
the TypeScript sources. From the repository root:

```sh
node --experimental-strip-types --test test/interop/ssh-wire/interop.test.mjs
```

The test runs Cargo with `--locked`, uses a fresh temporary target directory,
and deletes all temporary inputs and outputs afterwards. Cargo downloads only
the pinned public Rust dependency and its public crates.io dependencies when
they are not already available. `Cargo.lock` fixes the complete dependency
resolution. No repository build output, user-specific path, or remote write is
used.

The Rust crate's `to_ssh_wire` / `from_ssh_wire` format and authorized-key text
are the legacy two-field profile: SSH string algorithm name, then SSH string
certificate DER. JavaScript encodes and decodes both directions, and the test
compares the exact wire and text bytes.

RFC 6187 has a different profile: algorithm string, certificate count and
certificate strings, then OCSP-response count and response strings. This Rust
codec does not implement that profile. The test verifies that JavaScript's
RFC 6187 frame differs and that the Rust legacy decoder rejects it. No chain
verification or OCSP validation is performed by these serialization checks.
